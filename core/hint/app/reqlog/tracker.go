// SPDX-License-Identifier: MPL-2.0

// Package reqlog provides a bounded, default-off, hot-toggleable request and
// proxy-chain inspector for v2raya-core without modifying xray-core's source.
package reqlog

import (
	"context"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/v2rayA/v2raya-core/dns"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/session"
)

const (
	DefaultCapacity       = 1000
	MinCapacity           = 100
	MaxCapacity           = 5000
	DefaultMaxActive      = 2000
	DefaultIdleTimeoutSec = 1800
	MaxIdleTimeoutSec     = 86400

	maxHostLen    = 255
	maxPathLen    = 512
	maxErrLen     = 256
	maxRuleTagLen = 128
	maxChainHops  = 8
)

// ChainHop describes a single hop in the observed proxy/DNS resolution chain.
type ChainHop struct {
	Tag   string `json:"tag"`
	Proto string `json:"proto,omitempty"`
	Role  string `json:"role"` // "dialerProxy", "proxySettings", "outbound", "direct", "block", "upstream", "skipped", "cache"
}

// Record is a single captured request, connection, or DNS query.
type Record struct {
	ID             uint64     `json:"id"`
	Seq            uint64     `json:"seq"`
	TimestampMs    int64      `json:"timestampMs"`
	Kind           string     `json:"kind"`               // "tls", "http", "quic", "dns", "tcp", "udp"
	Network        string     `json:"network"`            // "TCP", "UDP"
	Protocol       string     `json:"protocol"`           // "TLS", "HTTP/1.1", "QUIC", "DNS", "TCP", "UDP"
	Method         string     `json:"method,omitempty"`   // HTTP method or DNS QType
	Host           string     `json:"host"`
	Port           int        `json:"port"`
	Path           string     `json:"path,omitempty"`
	OriginalTarget string     `json:"originalTarget,omitempty"`
	Sniffed        bool       `json:"sniffed,omitempty"`
	Status         string     `json:"status"` // "active", "closed", "blocked", "error"
	HTTPStatus     int        `json:"httpStatus,omitempty"`
	DNSRCode       string     `json:"dnsRcode,omitempty"`
	TTFBMs         *float64   `json:"ttfbMs,omitempty"`
	DurationMs     float64    `json:"durationMs"`
	UpBytes        int64      `json:"upBytes"`
	DownBytes      int64      `json:"downBytes"`
	InboundTag     string     `json:"inboundTag"`
	InboundProto   string     `json:"inboundProto,omitempty"`
	SourceAddr     string     `json:"sourceAddr,omitempty"`
	RuleTag        string     `json:"ruleTag,omitempty"`
	OutboundTag    string     `json:"outboundTag,omitempty"`
	Chain          []ChainHop `json:"chain,omitempty"`
	Resolved       string     `json:"resolved,omitempty"`
	FallbackNote   string     `json:"fallbackNote,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// State reports live capture configuration and bounded resource counters.
type State struct {
	Enabled        bool   `json:"enabled"`
	Capacity       int    `json:"capacity"`
	MaxActive      int    `json:"maxActive"`
	IncludeDNS     bool   `json:"includeDns"`
	PreciseTraffic bool   `json:"preciseTraffic"`
	IdleTimeoutSec int    `json:"idleTimeoutSec"`
	ActiveCount    int    `json:"activeCount"`
	TotalCount     int    `json:"totalCount"`
	EvictedCount   uint64 `json:"evictedCount"`
	LatestSeq      uint64 `json:"latestSeq"`
	EstMemoryBytes int64  `json:"estMemoryBytes"`
}

// ConfigPatch carries partial updates for hot toggling capture parameters.
type ConfigPatch struct {
	Enabled        *bool `json:"enabled,omitempty"`
	Capacity       *int  `json:"capacity,omitempty"`
	IncludeDNS     *bool `json:"includeDns,omitempty"`
	PreciseTraffic *bool `json:"preciseTraffic,omitempty"`
	IdleTimeoutSec *int  `json:"idleTimeoutSec,omitempty"`
}

// QueryRequest asks for incremental or full request snapshots.
type QueryRequest struct {
	SinceSeq uint64 `json:"sinceSeq,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// QueryResponse returns current tracker state plus updated/new records.
type QueryResponse struct {
	State    State    `json:"state"`
	Records  []Record `json:"records"`
	FullSync bool     `json:"fullSync"`
}

// CloseRequest closes one active connection by ID, or all active connections.
type CloseRequest struct {
	ID  uint64 `json:"id,omitempty"`
	All bool   `json:"all,omitempty"`
}

// CloseResponse reports how many active connections were interrupted.
type CloseResponse struct {
	Closed int `json:"closed"`
}

// liveHandle links a ring-buffer slot to live atomic counters and cancellation
// while a connection is active. Detached immediately on connection completion.
type liveHandle struct {
	startedAt     time.Time
	upBytes       atomic.Int64
	downBytes     atomic.Int64
	firstDownNano atomic.Int64 // nanoseconds since startedAt; -1 = none yet
	httpStatus    atomic.Int32
	cancelMu      sync.Mutex
	cancelFn      func()
	closed        bool
}

func (l *liveHandle) closeConn() bool {
	if l == nil {
		return false
	}
	l.cancelMu.Lock()
	if l.closed {
		l.cancelMu.Unlock()
		return false
	}
	l.closed = true
	fn := l.cancelFn
	l.cancelMu.Unlock()
	if fn != nil {
		fn()
		return true
	}
	return false
}

func (l *liveHandle) setCancel(fn func()) {
	l.cancelMu.Lock()
	if l.closed {
		l.cancelMu.Unlock()
		if fn != nil {
			fn()
		}
		return
	}
	l.cancelFn = fn
	l.cancelMu.Unlock()
}

type ringEntry struct {
	rec  Record
	live *liveHandle
}

// TrackerType returns the xray feature type key for Tracker.
// xray-core's RequireFeatures looks up reflect.PtrTo(paramType), so a callback
// accepting *Tracker matches (**Tracker)(nil).
func TrackerType() interface{} {
	return (**Tracker)(nil)
}

type contentTraceShard struct {
	mu sync.Mutex
	m  map[*session.Content]*traceContext
}

// Tracker stores bounded request history and active connection telemetry.
// All hot-path checks use lock-free atomics so disabled state incurs zero
// memory allocation and negligible CPU overhead.
type Tracker struct {
	enabled        atomic.Bool
	includeDNS     atomic.Bool
	preciseTraffic atomic.Bool
	lastAccessUnix atomic.Int64

	// contentTraces maps *session.Content -> *traceContext between
	// Dispatcher entry and outbound Handler.Dispatch so Router.PickRoute
	// can attach matched ruleTag without modifying xray-core. Sharded
	// mutex maps avoid sync.Map dirty-map promotion churn on ephemeral keys.
	contentTraces [16]contentTraceShard

	mu             sync.Mutex
	capacity       int
	maxActive      int
	idleTimeoutSec int
	nextID         uint64
	seq            uint64
	resetSeq       uint64
	evicted        uint64
	estRecordBytes int64

	// Circular buffer allocated lazily only while enabled.
	ring      []*ringEntry
	ringStart int
	ringCount int
	byID      map[uint64]*ringEntry
	active    map[uint64]*ringEntry

	stopIdle chan struct{}
	closed   bool
}

// NewTracker constructs a default-off bounded request tracker.
func NewTracker() *Tracker {
	t := &Tracker{
		capacity:       DefaultCapacity,
		maxActive:      DefaultMaxActive,
		idleTimeoutSec: DefaultIdleTimeoutSec,
	}
	t.includeDNS.Store(true)
	t.preciseTraffic.Store(true)
	return t
}

func (t *Tracker) Type() interface{} { return TrackerType() }
func (t *Tracker) Start() error      { return nil }
func (t *Tracker) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.stopIdleLocked()
	t.disableAndReleaseLocked()
	t.mu.Unlock()
	return nil
}

func (t *Tracker) Enabled() bool          { return t != nil && t.enabled.Load() }
func (t *Tracker) IncludeDNS() bool       { return t != nil && t.includeDNS.Load() }
func (t *Tracker) PreciseTraffic() bool   { return t != nil && t.preciseTraffic.Load() }
func (t *Tracker) ShouldObserveDNS() bool { return t.Enabled() && t.IncludeDNS() }

func (t *Tracker) touchAccess() {
	t.lastAccessUnix.Store(time.Now().Unix())
}

func (t *Tracker) traceShard(c *session.Content) *contentTraceShard {
	h := uintptr(unsafe.Pointer(c))
	return &t.contentTraces[(h>>4^h>>12)&15]
}

func (t *Tracker) registerContentTrace(c *session.Content, tc *traceContext) {
	if c == nil || tc == nil {
		return
	}
	sh := t.traceShard(c)
	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[*session.Content]*traceContext, 16)
	}
	sh.m[c] = tc
	sh.mu.Unlock()
}

func (t *Tracker) lookupContentTrace(c *session.Content) *traceContext {
	if c == nil {
		return nil
	}
	sh := t.traceShard(c)
	sh.mu.Lock()
	tc := sh.m[c]
	sh.mu.Unlock()
	return tc
}

func (t *Tracker) unregisterContentTrace(c *session.Content) {
	if c == nil {
		return
	}
	sh := t.traceShard(c)
	sh.mu.Lock()
	delete(sh.m, c)
	sh.mu.Unlock()
}

func (t *Tracker) clearContentTraces() {
	for i := range t.contentTraces {
		sh := &t.contentTraces[i]
		sh.mu.Lock()
		sh.m = nil
		sh.mu.Unlock()
	}
}

// State returns a snapshot of current capture configuration and resource stats.
func (t *Tracker) State() State {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stateLocked()
}

func (t *Tracker) stateLocked() State {
	enabled := t.enabled.Load()
	var est int64
	if enabled {
		est = t.estimateMemoryLocked()
	}
	return State{
		Enabled:        enabled,
		Capacity:       t.capacity,
		MaxActive:      t.maxActive,
		IncludeDNS:     t.includeDNS.Load(),
		PreciseTraffic: t.preciseTraffic.Load(),
		IdleTimeoutSec: t.idleTimeoutSec,
		ActiveCount:    len(t.active),
		TotalCount:     t.ringCount,
		EvictedCount:   t.evicted,
		LatestSeq:      t.seq,
		EstMemoryBytes: est,
	}
}

func (t *Tracker) estimateMemoryLocked() int64 {
	if t.ring == nil {
		return 0
	}
	// Backing slice pointer array + incrementally maintained record/live bytes + map overhead.
	est := int64(cap(t.ring))*8 + t.estRecordBytes
	est += int64(len(t.byID)+len(t.active)) * 48
	return est
}

func estimateEntryBytes(e *ringEntry) int64 {
	if e == nil {
		return 0
	}
	n := estimateRecordBytes(&e.rec)
	if e.live != nil {
		n += 128
	}
	return n
}

func estimateRecordBytes(r *Record) int64 {
	// Struct base (~280 bytes) + string payloads + chain slice.
	n := int64(280 +
		len(r.Kind) + len(r.Network) + len(r.Protocol) + len(r.Method) +
		len(r.Host) + len(r.Path) + len(r.OriginalTarget) + len(r.Status) +
		len(r.DNSRCode) + len(r.InboundTag) + len(r.InboundProto) +
		len(r.SourceAddr) + len(r.RuleTag) + len(r.OutboundTag) +
		len(r.Resolved) + len(r.FallbackNote) + len(r.Error))
	for _, h := range r.Chain {
		n += int64(48 + len(h.Tag) + len(h.Proto) + len(h.Role))
	}
	return n
}

// ApplyConfig applies hot configuration updates without restarting the core.
func (t *Tracker) ApplyConfig(patch ConfigPatch) State {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return t.stateLocked()
	}

	if patch.Capacity != nil {
		capVal := clampInt(*patch.Capacity, MinCapacity, MaxCapacity)
		if capVal != t.capacity {
			t.capacity = capVal
			if t.enabled.Load() {
				t.resizeRingLocked(capVal)
			}
		}
	}
	if patch.IncludeDNS != nil {
		t.includeDNS.Store(*patch.IncludeDNS)
	}
	if patch.PreciseTraffic != nil {
		t.preciseTraffic.Store(*patch.PreciseTraffic)
	}
	idleChanged := false
	if patch.IdleTimeoutSec != nil {
		idle := *patch.IdleTimeoutSec
		if idle < 0 {
			idle = 0
		} else if idle > MaxIdleTimeoutSec {
			idle = MaxIdleTimeoutSec
		}
		if idle != t.idleTimeoutSec {
			t.idleTimeoutSec = idle
			idleChanged = true
		}
	}

	if patch.Enabled != nil {
		want := *patch.Enabled
		was := t.enabled.Load()
		if want && !was {
			t.ring = make([]*ringEntry, t.capacity)
			t.ringStart = 0
			t.ringCount = 0
			t.byID = make(map[uint64]*ringEntry, min(t.capacity, 256))
			t.active = make(map[uint64]*ringEntry, 64)
			t.evicted = 0
			t.estRecordBytes = 0
			t.seq++
			t.resetSeq = t.seq
			t.touchAccess()
			t.enabled.Store(true)
			t.ensureIdleWatcherLocked()
		} else if !want && was {
			t.stopIdleLocked()
			t.disableAndReleaseLocked()
		}
	} else if t.enabled.Load() {
		t.touchAccess()
		if idleChanged {
			t.stopIdleLocked()
		}
		t.ensureIdleWatcherLocked()
	}

	return t.stateLocked()
}

func (t *Tracker) disableAndReleaseLocked() {
	t.enabled.Store(false)
	// Release references so GC can reclaim all ring & active map memory immediately.
	t.ring = nil
	t.ringStart = 0
	t.ringCount = 0
	t.byID = nil
	t.active = nil
	t.evicted = 0
	t.estRecordBytes = 0
	t.clearContentTraces()
}

func (t *Tracker) resizeRingLocked(newCap int) {
	if t.ring == nil {
		t.ring = make([]*ringEntry, newCap)
		t.ringStart = 0
		t.ringCount = 0
		t.estRecordBytes = 0
		return
	}
	oldLen := len(t.ring)
	keep := min(t.ringCount, newCap)
	dropped := t.ringCount - keep
	newRing := make([]*ringEntry, newCap)
	startOffset := t.ringCount - keep
	for i := 0; i < dropped; i++ {
		old := t.ring[(t.ringStart+i)%oldLen]
		if old != nil {
			t.estRecordBytes -= estimateEntryBytes(old)
			delete(t.byID, old.rec.ID)
			t.evicted++
		}
	}
	if t.estRecordBytes < 0 {
		t.estRecordBytes = 0
	}
	for i := 0; i < keep; i++ {
		newRing[i] = t.ring[(t.ringStart+startOffset+i)%oldLen]
	}
	t.ring = newRing
	t.ringStart = 0
	t.ringCount = keep
	if dropped > 0 {
		t.seq++
		t.resetSeq = t.seq
	}
}

func (t *Tracker) ensureIdleWatcherLocked() {
	if t.idleTimeoutSec <= 0 {
		t.stopIdleLocked()
		return
	}
	if t.stopIdle != nil {
		return
	}
	stop := make(chan struct{})
	t.stopIdle = stop
	go t.idleLoop(stop, time.Duration(t.idleTimeoutSec)*time.Second)
}

func (t *Tracker) stopIdleLocked() {
	if t.stopIdle != nil {
		close(t.stopIdle)
		t.stopIdle = nil
	}
}

func (t *Tracker) idleLoop(stop <-chan struct{}, timeout time.Duration) {
	wait := timeout
	if wait < time.Second {
		wait = time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
			t.mu.Lock()
			if !t.enabled.Load() || t.idleTimeoutSec <= 0 || t.closed {
				t.mu.Unlock()
				return
			}
			target := time.Duration(t.idleTimeoutSec) * time.Second
			last := t.lastAccessUnix.Load()
			elapsed := time.Since(time.Unix(last, 0))
			if last > 0 && elapsed >= target {
				t.stopIdle = nil
				t.disableAndReleaseLocked()
				t.mu.Unlock()
				return
			}
			remaining := target - elapsed
			if remaining < time.Second {
				remaining = time.Second
			}
			t.mu.Unlock()
			timer.Reset(remaining)
		}
	}
}

// Clear drops all buffered historical records while preserving live active
// connections (if still enabled) and resetting evicted counters.
func (t *Tracker) Clear() State {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled.Load() || t.ring == nil {
		return t.stateLocked()
	}
	t.touchAccess()
	clear(t.ring)
	t.ringStart = 0
	t.ringCount = 0
	t.byID = make(map[uint64]*ringEntry, len(t.active))
	t.evicted = 0
	t.estRecordBytes = 0
	t.seq++
	t.resetSeq = t.seq
	// Re-insert still-active connections so they remain observable and closable.
	for _, e := range t.active {
		t.seq++
		e.rec.Seq = t.seq
		t.pushRingLocked(e)
	}
	return t.stateLocked()
}

// CloseConnections interrupts one active connection by ID or all active connections.
func (t *Tracker) CloseConnections(req CloseRequest) int {
	t.mu.Lock()
	if !t.enabled.Load() || len(t.active) == 0 {
		t.mu.Unlock()
		return 0
	}
	t.touchAccess()
	var handles []*liveHandle
	if req.All {
		handles = make([]*liveHandle, 0, len(t.active))
		for _, e := range t.active {
			if e.live != nil {
				handles = append(handles, e.live)
			}
		}
	} else if req.ID > 0 {
		if e, ok := t.active[req.ID]; ok && e.live != nil {
			handles = append(handles, e.live)
		}
	}
	t.mu.Unlock()

	closed := 0
	for _, h := range handles {
		if h.closeConn() {
			closed++
		}
	}
	return closed
}

func (t *Tracker) beginRecord(rec Record, live *liveHandle) (uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled.Load() || t.ring == nil {
		return 0, false
	}
	t.nextID++
	t.seq++
	rec.ID = t.nextID
	rec.Seq = t.seq
	sanitizeRecord(&rec)

	entry := &ringEntry{rec: rec}
	if live != nil && rec.Status == "active" && len(t.active) < t.maxActive {
		entry.live = live
		t.active[rec.ID] = entry
	}
	t.pushRingLocked(entry)
	return rec.ID, true
}

func (t *Tracker) pushRingLocked(e *ringEntry) {
	capLen := len(t.ring)
	if capLen == 0 {
		return
	}
	if t.ringCount < capLen {
		idx := (t.ringStart + t.ringCount) % capLen
		t.ring[idx] = e
		t.ringCount++
	} else {
		old := t.ring[t.ringStart]
		if old != nil {
			t.estRecordBytes -= estimateEntryBytes(old)
			if t.estRecordBytes < 0 {
				t.estRecordBytes = 0
			}
			delete(t.byID, old.rec.ID)
			t.evicted++
		}
		t.ring[t.ringStart] = e
		t.ringStart = (t.ringStart + 1) % capLen
	}
	t.estRecordBytes += estimateEntryBytes(e)
	t.byID[e.rec.ID] = e
}

func (t *Tracker) appendHop(id uint64, hop ChainHop) {
	if id == 0 || hop.Tag == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled.Load() {
		return
	}
	e := t.byID[id]
	inRing := e != nil
	if e == nil {
		e = t.active[id]
	}
	if e == nil || len(e.rec.Chain) >= maxChainHops {
		return
	}
	for _, existing := range e.rec.Chain {
		if existing.Tag == hop.Tag && existing.Role == hop.Role {
			return
		}
	}
	// Prepend dialerProxy/proxySettings relay hops before the final landing hop
	// so physical traffic order reads relay -> landing.
	if (hop.Role == "dialerProxy" || hop.Role == "proxySettings") && len(e.rec.Chain) > 0 {
		e.rec.Chain = append([]ChainHop{hop}, e.rec.Chain...)
	} else {
		e.rec.Chain = append(e.rec.Chain, hop)
	}
	if inRing {
		t.estRecordBytes += int64(48 + len(hop.Tag) + len(hop.Proto) + len(hop.Role))
	}
	t.seq++
	e.rec.Seq = t.seq
}

func (t *Tracker) finishRecord(id uint64, live *liveHandle, status, errMsg string, dur time.Duration) {
	if id == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled.Load() {
		return
	}
	e := t.byID[id]
	inRing := e != nil
	if e == nil {
		e = t.active[id]
	}
	delete(t.active, id)
	if e == nil {
		return
	}
	var beforeBytes int64
	if inRing {
		beforeBytes = estimateEntryBytes(e)
	}
	if live != nil {
		applyLiveMetrics(&e.rec, live, dur)
	} else {
		e.rec.DurationMs = roundMs(dur)
	}
	e.live = nil
	if e.rec.Status != "blocked" {
		if errMsg != "" {
			e.rec.Status = "error"
			e.rec.Error = truncateStr(errMsg, maxErrLen)
		} else if status != "" {
			e.rec.Status = status
		} else {
			e.rec.Status = "closed"
		}
	}
	if inRing {
		t.estRecordBytes += estimateEntryBytes(e) - beforeBytes
		if t.estRecordBytes < 0 {
			t.estRecordBytes = 0
		}
	}
	t.seq++
	e.rec.Seq = t.seq
}

// RecordDNS records a completed query from core/dns when capture and DNS
// tracking are both enabled.
func (t *Tracker) RecordDNS(tr dns.QueryTrace) {
	if !t.Enabled() || !t.IncludeDNS() {
		return
	}
	rttMs := roundMs(tr.RTT)
	status := "closed"
	if tr.Error != "" {
		status = "error"
	} else if tr.Policy == "reject" || tr.RCode == "REFUSED" {
		status = "blocked"
	}

	chain := make([]ChainHop, 0, len(tr.Skipped)+2)
	for _, s := range tr.Skipped {
		if len(chain) >= maxChainHops-2 {
			break
		}
		chain = append(chain, ChainHop{Tag: truncateStr(s, 128), Proto: "DNS", Role: "skipped"})
	}
	if tr.Cached {
		chain = append(chain, ChainHop{Tag: "cache", Proto: "DnsCache", Role: "cache"})
	} else if tr.Policy == "local" {
		chain = append(chain, ChainHop{Tag: "local", Proto: "RFC6761", Role: "direct"})
	} else if tr.Policy == "reject" {
		chain = append(chain, ChainHop{Tag: "reject", Proto: "REFUSED", Role: "block"})
	} else if tr.Upstream != "" {
		chain = append(chain, ChainHop{Tag: truncateStr(tr.Upstream, 128), Proto: dnsUpstreamProto(tr.Upstream), Role: "upstream"})
		if tr.ProxyTag != "" && tr.ProxyTag != "direct" {
			chain = append(chain, ChainHop{Tag: truncateStr(tr.ProxyTag, 128), Role: "outbound"})
		} else {
			chain = append(chain, ChainHop{Tag: "direct", Proto: "freedom", Role: "direct"})
		}
	}

	var fallbackNote string
	if len(tr.Skipped) > 0 {
		fallbackNote = "failover skipped: " + strings.Join(tr.Skipped, ", ")
	}
	resolved := strings.Join(tr.Answers, ", ")
	if resolved == "" && tr.RCode != "" && tr.RCode != "NOERROR" {
		resolved = tr.RCode
	}
	rcode := tr.RCode
	if tr.Cached && rcode == "NOERROR" {
		rcode = "CACHE"
	}

	outboundTag := tr.ProxyTag
	if tr.Cached {
		outboundTag = "cache"
	} else if tr.Policy == "reject" {
		outboundTag = "block"
	} else if outboundTag == "" {
		outboundTag = "direct"
	}

	rec := Record{
		TimestampMs:    tr.Timestamp.UnixMilli(),
		Kind:           "dns",
		Network:        "UDP",
		Protocol:       "DNS",
		Method:         tr.QType,
		Host:           strings.TrimSuffix(tr.Domain, "."),
		Port:           53,
		OriginalTarget: strings.TrimSuffix(tr.Domain, ".") + " (" + tr.QType + ")",
		Status:         status,
		DNSRCode:       rcode,
		TTFBMs:         &rttMs,
		DurationMs:     rttMs,
		InboundTag:     "dns-in",
		InboundProto:   "core/dns",
		SourceAddr:     tr.ClientAddr,
		RuleTag:        tr.RuleID,
		OutboundTag:    outboundTag,
		Chain:          chain,
		Resolved:       truncateStr(resolved, 256),
		FallbackNote:   truncateStr(fallbackNote, 256),
		Error:          truncateStr(tr.Error, maxErrLen),
	}
	_, _ = t.beginRecord(rec, nil)
}

// Query returns incremental updates since SinceSeq (plus live metrics for all
// active connections), or a full snapshot when SinceSeq is 0 or evicted.
func (t *Tracker) Query(req QueryRequest) QueryResponse {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled.Load() || t.ring == nil {
		return QueryResponse{State: t.stateLocked(), FullSync: true}
	}
	t.touchAccess()

	limit := req.Limit
	if limit <= 0 || limit > t.capacity {
		limit = t.capacity
	}

	fullSync := req.SinceSeq == 0 || req.SinceSeq < t.resetSeq || req.SinceSeq > t.seq
	if !fullSync && t.ringCount > 0 {
		oldest := t.ring[t.ringStart]
		if oldest != nil && req.SinceSeq < oldest.rec.Seq-1 && t.evicted > 0 {
			fullSync = true
		}
	}

	now := time.Now()
	maxOut := min(t.ringCount, limit)
	allocHint := maxOut
	if !fullSync {
		delta := 0
		if t.seq > req.SinceSeq {
			diff := t.seq - req.SinceSeq
			if diff > uint64(maxOut) {
				delta = maxOut
			} else {
				delta = int(diff)
			}
		}
		allocHint = min(len(t.active)+delta, maxOut)
	}
	var out []Record
	if allocHint > 0 {
		out = make([]Record, 0, allocHint)
	}
	// Iterate newest to oldest.
	for i := t.ringCount - 1; i >= 0 && len(out) < limit; i-- {
		e := t.ring[(t.ringStart+i)%len(t.ring)]
		if e == nil {
			continue
		}
		if !fullSync && e.rec.Seq <= req.SinceSeq && e.live == nil {
			continue
		}
		cp := cloneRecord(&e.rec)
		if e.live != nil {
			applyLiveMetrics(&cp, e.live, now.Sub(e.live.startedAt))
		}
		out = append(out, cp)
	}

	return QueryResponse{
		State:    t.stateLocked(),
		Records:  out,
		FullSync: fullSync,
	}
}

func cloneRecord(r *Record) Record {
	cp := *r
	if r.TTFBMs != nil {
		v := *r.TTFBMs
		cp.TTFBMs = &v
	}
	if len(r.Chain) > 0 {
		cp.Chain = make([]ChainHop, len(r.Chain))
		copy(cp.Chain, r.Chain)
	}
	return cp
}

func applyLiveMetrics(rec *Record, live *liveHandle, dur time.Duration) {
	if live == nil {
		return
	}
	rec.UpBytes = live.upBytes.Load()
	rec.DownBytes = live.downBytes.Load()
	rec.DurationMs = roundMs(dur)
	if first := live.firstDownNano.Load(); first >= 0 {
		v := roundMs(time.Duration(first))
		rec.TTFBMs = &v
	}
	if code := int(live.httpStatus.Load()); code > 0 {
		rec.HTTPStatus = code
	}
}

func sanitizeRecord(r *Record) {
	r.Host = truncateStr(r.Host, maxHostLen)
	r.Path = truncateStr(r.Path, maxPathLen)
	r.OriginalTarget = truncateStr(r.OriginalTarget, maxHostLen+16)
	r.RuleTag = truncateStr(r.RuleTag, maxRuleTagLen)
	r.OutboundTag = truncateStr(r.OutboundTag, maxRuleTagLen)
	r.InboundTag = truncateStr(r.InboundTag, maxRuleTagLen)
	r.Error = truncateStr(r.Error, maxErrLen)
	r.FallbackNote = truncateStr(r.FallbackNote, maxErrLen)
	if len(r.Chain) > maxChainHops {
		r.Chain = r.Chain[:maxChainHops]
	}
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func roundMs(d time.Duration) float64 {
	if d < 0 {
		return 0
	}
	return math.Round(float64(d)/float64(time.Millisecond)*10) / 10
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func dnsUpstreamProto(u string) string {
	low := strings.ToLower(u)
	switch {
	case strings.HasPrefix(low, "https://"):
		return "DoH"
	case strings.HasPrefix(low, "tls://"):
		return "DoT"
	case strings.HasPrefix(low, "tcp://"):
		return "TCP"
	default:
		return "UDP"
	}
}

func init() {
	common.Must(common.RegisterConfig((*TrackerConfig)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		return NewTracker(), nil
	}))
}
