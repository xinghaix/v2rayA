package dns

import (
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const metricsFastQTypeMax = 65

type dnsMetricCounters struct {
	totalQueries    sync.Counter[int64]
	totalResponses  sync.Counter[int64]
	totalErrors     sync.Counter[int64]
	totalTimeouts   sync.Counter[int64]
	fastQTypes      [metricsFastQTypeMax + 1]sync.Counter[int64]
	cacheHits       sync.Counter[int64]
	cacheMisses     sync.Counter[int64]
	cacheEvictions  sync.Counter[int64]
	prefetchCount   sync.Counter[int64]
	latencyCounts   [6]sync.Counter[int64]
	routedQueries   sync.Counter[int64]
	rejectedQueries sync.Counter[int64]
	bypassedQueries sync.Counter[int64]
}

// DnsMetrics DNS 模块指标收集器
// 使用 Go 1.28 分片 sync.Counter 与读无锁 copy-on-write map 确保高并发热路径低竞争、零接口装箱分配
type DnsMetrics struct {
	counters atomic.Pointer[dnsMetricCounters]

	// 罕见记录类型回落 sync.Map（常见类型 0..65 走定长分片计数器数组）
	QueriesByType sync.Map // map[QueryType]*sync.Counter[int64] (for QType > metricsFastQTypeMax)

	// 按上游/规则统计（读无锁 copy-on-write 不可变 map 快照）
	upstreamMapPtr atomic.Pointer[map[string]*upstreamMetricState]
	errorMapPtr    atomic.Pointer[map[string]*sync.Counter[int64]]
	ruleMapPtr     atomic.Pointer[map[string]*sync.Counter[int64]]
	mapsMu         sync.Mutex

	// 延迟分布标签
	LatencyBuckets []LatencyBucket

	mu        sync.Mutex
	startedAt time.Time
}

// UpstreamMetrics 上游服务器的详细指标（用于快照展示）
type UpstreamMetrics struct {
	Queries   int64
	Successes int64
	Errors    int64
	AvgRTT    time.Duration
	MinRTT    time.Duration
	MaxRTT    time.Duration
	LastQuery time.Time
}

type upstreamMetricState struct {
	queries       sync.Counter[int64]
	successes     sync.Counter[int64]
	errors        sync.Counter[int64]
	lastQueryNano atomic.Int64
	mu            sync.Mutex
	avgRTT        time.Duration
	minRTT        time.Duration
	maxRTT        time.Duration
}

// LatencyBucket 延迟分布区间
type LatencyBucket struct {
	Label string // "<1ms", "1-5ms", "5-10ms", "10-50ms", "50-200ms", "200ms+"
	Count int64
}

// MetricsSnapshot 指标快照，用于一次性读取所有指标
type MetricsSnapshot struct {
	TotalQueries      int64
	TotalResponses    int64
	TotalErrors       int64
	TotalTimeouts     int64
	QueriesByType     map[string]int64
	QueriesByUpstream map[string]*UpstreamMetrics
	ErrorsByUpstream  map[string]int64
	HitsByRule        map[string]int64
	CacheHits         int64
	CacheMisses       int64
	CacheEvictions    int64
	PrefetchCount     int64
	LatencyBuckets    []LatencyBucket
	RoutedQueries     int64
	RejectedQueries   int64
	BypassedQueries   int64
	Uptime            string
}

// NewDnsMetrics 创建新的指标收集器
func NewDnsMetrics() *DnsMetrics {
	m := &DnsMetrics{
		startedAt: time.Now(),
		LatencyBuckets: []LatencyBucket{
			{Label: "<1ms", Count: 0},
			{Label: "1-5ms", Count: 0},
			{Label: "5-10ms", Count: 0},
			{Label: "10-50ms", Count: 0},
			{Label: "50-200ms", Count: 0},
			{Label: "200ms+", Count: 0},
		},
	}
	m.counters.Store(&dnsMetricCounters{})
	emptyUp := make(map[string]*upstreamMetricState)
	emptyErr := make(map[string]*sync.Counter[int64])
	emptyRule := make(map[string]*sync.Counter[int64])
	m.upstreamMapPtr.Store(&emptyUp)
	m.errorMapPtr.Store(&emptyErr)
	m.ruleMapPtr.Store(&emptyRule)
	return m
}

func (m *DnsMetrics) getCounters() *dnsMetricCounters {
	if c := m.counters.Load(); c != nil {
		return c
	}
	fresh := &dnsMetricCounters{}
	if m.counters.CompareAndSwap(nil, fresh) {
		return fresh
	}
	return m.counters.Load()
}

// getOrCreateUpstreamMetrics 获取或创建上游指标（热路径读无锁、零分配）
func (m *DnsMetrics) getOrCreateUpstreamMetrics(upstream string) *upstreamMetricState {
	if mp := m.upstreamMapPtr.Load(); mp != nil {
		if um, ok := (*mp)[upstream]; ok {
			return um
		}
	}
	m.mapsMu.Lock()
	defer m.mapsMu.Unlock()
	cur := m.upstreamMapPtr.Load()
	if cur != nil {
		if um, ok := (*cur)[upstream]; ok {
			return um
		}
	}
	var nextLen int
	if cur != nil {
		nextLen = len(*cur)
	}
	next := make(map[string]*upstreamMetricState, nextLen+1)
	if cur != nil {
		maps.Copy(next, *cur)
	}
	um := &upstreamMetricState{minRTT: time.Duration(1<<63 - 1)}
	next[upstream] = um
	m.upstreamMapPtr.Store(&next)
	return um
}

func (m *DnsMetrics) getOrCreateStringCounter(ptr *atomic.Pointer[map[string]*sync.Counter[int64]], key string) *sync.Counter[int64] {
	if mp := ptr.Load(); mp != nil {
		if c, ok := (*mp)[key]; ok {
			return c
		}
	}
	m.mapsMu.Lock()
	defer m.mapsMu.Unlock()
	cur := ptr.Load()
	if cur != nil {
		if c, ok := (*cur)[key]; ok {
			return c
		}
	}
	var nextLen int
	if cur != nil {
		nextLen = len(*cur)
	}
	next := make(map[string]*sync.Counter[int64], nextLen+1)
	if cur != nil {
		maps.Copy(next, *cur)
	}
	c := &sync.Counter[int64]{}
	next[key] = c
	ptr.Store(&next)
	return c
}

// getOrInitCounter 获取或初始化一个 sync.Counter 计数器（仅罕见 QType 使用）
func getOrInitCounter(m *sync.Map, key interface{}) *sync.Counter[int64] {
	if v, ok := m.Load(key); ok {
		return v.(*sync.Counter[int64])
	}
	v, _ := m.LoadOrStore(key, &sync.Counter[int64]{})
	return v.(*sync.Counter[int64])
}

// RecordQuery 记录一次查询
func (m *DnsMetrics) RecordQuery(query *DnsQuery, upstream string) {
	c := m.getCounters()
	c.totalQueries.Add(1)

	if query.QType <= metricsFastQTypeMax {
		c.fastQTypes[query.QType].Add(1)
	} else {
		counter := getOrInitCounter(&m.QueriesByType, query.QType)
		counter.Add(1)
	}

	if upstream != "" {
		um := m.getOrCreateUpstreamMetrics(upstream)
		um.queries.Add(1)
		now := time.Now().UnixNano()
		if prev := um.lastQueryNano.Load(); now-prev >= int64(time.Second) {
			um.lastQueryNano.Store(now)
		}
	}
}

// RecordResponse 记录一次响应
func (m *DnsMetrics) RecordResponse(resp *DnsResponse, rtt time.Duration) {
	m.getCounters().totalResponses.Add(1)
	m.recordLatency(rtt)

	upstream := resp.Upstream
	if upstream != "" {
		um := m.getOrCreateUpstreamMetrics(upstream)
		um.successes.Add(1)
		if rtt > 0 {
			um.mu.Lock()
			if um.avgRTT == 0 {
				um.avgRTT = rtt
			} else {
				um.avgRTT = (um.avgRTT*2 + rtt) / 3
			}
			if rtt < um.minRTT {
				um.minRTT = rtt
			}
			if rtt > um.maxRTT {
				um.maxRTT = rtt
			}
			um.mu.Unlock()
		}
	}
}

// RecordError 记录一次错误
func (m *DnsMetrics) RecordError(upstream string, err error) {
	m.getCounters().totalErrors.Add(1)

	if upstream != "" {
		counter := m.getOrCreateStringCounter(&m.errorMapPtr, upstream)
		counter.Add(1)

		um := m.getOrCreateUpstreamMetrics(upstream)
		um.errors.Add(1)
	}
}

// RecordTimeout 记录一次超时
func (m *DnsMetrics) RecordTimeout(upstream string) {
	m.getCounters().totalTimeouts.Add(1)
	m.RecordError(upstream, fmt.Errorf("timeout"))
}

// RecordCacheHit 记录缓存命中
func (m *DnsMetrics) RecordCacheHit() {
	m.getCounters().cacheHits.Add(1)
}

// RecordCacheMiss 记录缓存未命中
func (m *DnsMetrics) RecordCacheMiss() {
	m.getCounters().cacheMisses.Add(1)
}

// RecordCacheEviction 记录缓存淘汰
func (m *DnsMetrics) RecordCacheEviction() {
	m.getCounters().cacheEvictions.Add(1)
}

// RecordPrefetch 记录预取
func (m *DnsMetrics) RecordPrefetch() {
	m.getCounters().prefetchCount.Add(1)
}

// RecordRuleHit 记录规则命中
func (m *DnsMetrics) RecordRuleHit(ruleID string) {
	if ruleID == "" {
		return
	}
	counter := m.getOrCreateStringCounter(&m.ruleMapPtr, ruleID)
	counter.Add(1)
}

// RecordAction 记录分流动作
func (m *DnsMetrics) RecordAction(action string) {
	c := m.getCounters()
	switch action {
	case "route":
		c.routedQueries.Add(1)
	case "reject":
		c.rejectedQueries.Add(1)
	case "bypass":
		c.bypassedQueries.Add(1)
	}
}

// recordLatency 记录延迟到对应区间（无锁分片递增）
func (m *DnsMetrics) recordLatency(rtt time.Duration) {
	ms := rtt.Milliseconds()
	var idx int
	switch {
	case ms < 1:
		idx = 0
	case ms <= 5:
		idx = 1
	case ms <= 10:
		idx = 2
	case ms <= 50:
		idx = 3
	case ms <= 200:
		idx = 4
	default:
		idx = 5
	}
	m.getCounters().latencyCounts[idx].Add(1)
}

// Snapshot 返回当前指标的快照
func (m *DnsMetrics) Snapshot() *MetricsSnapshot {
	m.mu.Lock()
	startedAt := m.startedAt
	m.mu.Unlock()

	c := m.getCounters()
	s := &MetricsSnapshot{
		TotalQueries:      c.totalQueries.Value(),
		TotalResponses:    c.totalResponses.Value(),
		TotalErrors:       c.totalErrors.Value(),
		TotalTimeouts:     c.totalTimeouts.Value(),
		CacheHits:         c.cacheHits.Value(),
		CacheMisses:       c.cacheMisses.Value(),
		CacheEvictions:    c.cacheEvictions.Value(),
		PrefetchCount:     c.prefetchCount.Value(),
		RoutedQueries:     c.routedQueries.Value(),
		RejectedQueries:   c.rejectedQueries.Value(),
		BypassedQueries:   c.bypassedQueries.Value(),
		Uptime:            time.Since(startedAt).Round(time.Second).String(),
		QueriesByType:     make(map[string]int64),
		QueriesByUpstream: make(map[string]*UpstreamMetrics),
		ErrorsByUpstream:  make(map[string]int64),
		HitsByRule:        make(map[string]int64),
	}

	for qt := range c.fastQTypes {
		if n := c.fastQTypes[qt].Value(); n > 0 {
			s.QueriesByType[QTypeToString(QueryType(qt))] = n
		}
	}
	m.QueriesByType.Range(func(key, val interface{}) bool {
		qt := key.(QueryType)
		counter := val.(*sync.Counter[int64])
		s.QueriesByType[QTypeToString(qt)] = counter.Value()
		return true
	})

	if mp := m.upstreamMapPtr.Load(); mp != nil && len(*mp) > 0 {
		maps.Grow(s.QueriesByUpstream, len(*mp))
		for upstream, um := range *mp {
			um.mu.Lock()
			avgRTT, minRTT, maxRTT := um.avgRTT, um.minRTT, um.maxRTT
			um.mu.Unlock()
			var lastQuery time.Time
			if ns := um.lastQueryNano.Load(); ns > 0 {
				lastQuery = time.Unix(0, ns)
			}
			s.QueriesByUpstream[upstream] = &UpstreamMetrics{
				Queries:   um.queries.Value(),
				Successes: um.successes.Value(),
				Errors:    um.errors.Value(),
				AvgRTT:    avgRTT,
				MinRTT:    minRTT,
				MaxRTT:    maxRTT,
				LastQuery: lastQuery,
			}
		}
	}

	if mp := m.errorMapPtr.Load(); mp != nil && len(*mp) > 0 {
		maps.Grow(s.ErrorsByUpstream, len(*mp))
		for k, counter := range *mp {
			s.ErrorsByUpstream[k] = counter.Value()
		}
	}

	if mp := m.ruleMapPtr.Load(); mp != nil && len(*mp) > 0 {
		maps.Grow(s.HitsByRule, len(*mp))
		for k, counter := range *mp {
			s.HitsByRule[k] = counter.Value()
		}
	}

	s.LatencyBuckets = make([]LatencyBucket, len(m.LatencyBuckets))
	for i := range m.LatencyBuckets {
		s.LatencyBuckets[i] = LatencyBucket{
			Label: m.LatencyBuckets[i].Label,
			Count: c.latencyCounts[i].Value(),
		}
	}

	return s
}

// Reset 重置所有指标
func (m *DnsMetrics) Reset() {
	m.counters.Store(&dnsMetricCounters{})

	m.QueriesByType.Range(func(key, _ interface{}) bool {
		m.QueriesByType.Delete(key)
		return true
	})

	m.mapsMu.Lock()
	emptyUp := make(map[string]*upstreamMetricState)
	emptyErr := make(map[string]*sync.Counter[int64])
	emptyRule := make(map[string]*sync.Counter[int64])
	m.upstreamMapPtr.Store(&emptyUp)
	m.errorMapPtr.Store(&emptyErr)
	m.ruleMapPtr.Store(&emptyRule)
	m.mapsMu.Unlock()

	m.mu.Lock()
	m.startedAt = time.Now()
	m.mu.Unlock()
}

// String 返回人类可读的指标概要
func (m *DnsMetrics) String() string {
	s := m.Snapshot()
	var b strings.Builder
	b.WriteString(fmt.Sprintf("📊 DNS Metrics (uptime: %s)\n", s.Uptime))
	b.WriteString(fmt.Sprintf("   Queries: %d total, %d responses, %d errors, %d timeouts\n",
		s.TotalQueries, s.TotalResponses, s.TotalErrors, s.TotalTimeouts))
	b.WriteString(fmt.Sprintf("   Cache: %d hits, %d misses, %d evictions, %d prefetches\n",
		s.CacheHits, s.CacheMisses, s.CacheEvictions, s.PrefetchCount))
	b.WriteString(fmt.Sprintf("   Actions: %d routed, %d rejected, %d bypassed\n",
		s.RoutedQueries, s.RejectedQueries, s.BypassedQueries))

	if len(s.QueriesByType) > 0 {
		b.WriteString("   By Type:\n")
		for qt, count := range s.QueriesByType {
			b.WriteString(fmt.Sprintf("     %s: %d\n", qt, count))
		}
	}
	if len(s.QueriesByUpstream) > 0 {
		b.WriteString("   By Upstream:\n")
		for upstream, um := range s.QueriesByUpstream {
			b.WriteString(fmt.Sprintf("     %s: queries=%d successes=%d errors=%d avgRTT=%s\n",
				upstream, um.Queries, um.Successes, um.Errors, um.AvgRTT))
		}
	}
	if len(s.HitsByRule) > 0 {
		b.WriteString("   Rule Hits:\n")
		for ruleID, count := range s.HitsByRule {
			b.WriteString(fmt.Sprintf("     %s: %d\n", ruleID, count))
		}
	}
	if len(s.LatencyBuckets) > 0 {
		b.WriteString("   Latency Distribution:\n")
		for _, lb := range s.LatencyBuckets {
			if lb.Count > 0 {
				b.WriteString(fmt.Sprintf("     %s: %d\n", lb.Label, lb.Count))
			}
		}
	}
	return b.String()
}
