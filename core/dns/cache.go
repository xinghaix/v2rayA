package dns

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	cacheInlineTTLSlots   = 8
	cacheExpiredTailProbe = 8
	wireReplyPoolBufCap   = 1500
)

var cacheEpoch = time.Now()

func cacheNowMono() int64 {
	return int64(time.Since(cacheEpoch))
}

var dnsWireReplyPool = sync.Pool{
	New: func() any {
		b := make([]byte, wireReplyPoolBufCap)
		return &b
	},
}

func releaseWireReplyBuf(bp *[]byte) {
	if bp == nil || cap(*bp) > 8192 {
		return
	}
	dnsWireReplyPool.Put(bp)
}

// CacheKey 缓存键 - 五元组确保按上游、渠道、域名、类型与直连 ECS 前缀隔离
type CacheKey struct {
	UpstreamAddr string       // 上游地址
	ProxyTag     string       // 代理渠道标签
	Name         string       // 查询域名（小写）
	QType        QueryType    // 查询类型
	ECSSubnet    ECSSubnetKey // 直连上游发送的掩码后 ECS 前缀（指针无关值类型）
}

// cachedWirePayload holds the compact pointer-free RFC 1035 representation of a
// cached DNS response (upstream OPT stripped) plus pre-indexed RR TTL offsets.
type cachedWirePayload struct {
	wire           []byte
	ttlOffInline   [cacheInlineTTLSlots]uint16
	ttlOffExtra    []uint16
	ttlOffCount    uint16
	answerTTLCount uint16
	rcode          int
	origTTL        uint32
	hasRRSIG       bool
	isNil          bool
	upstream       string
	proxyTag       string
	fallbackResp   *DnsResponse
}

func (p *cachedWirePayload) ttlOffsetAt(i int) uint16 {
	if i < cacheInlineTTLSlots {
		return p.ttlOffInline[i]
	}
	return p.ttlOffExtra[i-cacheInlineTTLSlots]
}

// CacheEntry 缓存条目（内联侵入式双向链表，无 container/list.Element 与 time.Location 指针开销）
type CacheEntry struct {
	prev                 *CacheEntry
	next                 *CacheEntry
	Key                  CacheKey
	payload              cachedWirePayload
	OriginalTTL          uint32        // 上游返回的原始 TTL
	EffectiveTTL         uint32        // 钳制后的生效 TTL
	storedMono           int64         // 相对 cacheEpoch 的单调存储时间（ns）
	expiresMono          int64         // 相对 cacheEpoch 的单调过期时间（ns）
	promotedSeq          atomic.Uint64 // 最近一次提升至 LRU 头部时的写序号
	Prefetching          bool          // 是否正在预取
	Negative             bool          // 是否为负缓存
	PrefetchFailCount    int           // 预取失败次数
	PrefetchBackoff      time.Duration // 当前预取退避时长
	lastPrefetchFailMono int64         // 上次预取失败时间（ns，0 表示未失败）
}

// DnsCache DNS 缓存（LRU + TTL 双淘汰）
type DnsCache struct {
	config          *CacheConfig
	entries         map[CacheKey]*CacheEntry
	head            *CacheEntry // MRU head
	tail            *CacheEntry // LRU tail
	count           int
	mu              sync.RWMutex
	maxSize         int
	frontWindow     uint64 // 前窗口内热点读在 RLock 下免写锁提升；maxSize < 16 时为 0 保持严格 LRU
	writeSeq        atomic.Uint64
	statHits        sync.Counter[int64]
	statMisses      sync.Counter[int64]
	statEvictions   sync.Counter[int64]
	statPrefetchCnt sync.Counter[int64]
}

// CacheStats 缓存统计
type CacheStats struct {
	Size        int
	Hits        int64
	Misses      int64
	Evictions   int64
	PrefetchCnt int64
	HitRate     float64
}

// NewDnsCache 创建新的 DNS 缓存实例
func NewDnsCache(config *CacheConfig) *DnsCache {
	maxSize := config.Size
	if maxSize <= 0 {
		maxSize = 4096
	}
	var frontWindow uint64
	if maxSize >= 16 {
		frontWindow = uint64(maxSize / 8)
	}
	return &DnsCache{
		config:      config,
		entries:     make(map[CacheKey]*CacheEntry),
		maxSize:     maxSize,
		frontWindow: frontWindow,
	}
}

// calculateEffectiveTTL 计算生效 TTL（参照 mihomo 策略）
// 公式: effectiveTTL = min(max(minTTL, originalTTL), maxTTL)
func calculateEffectiveTTL(originalTTL uint32, minTTL, maxTTL int) uint32 {
	if minTTL <= 0 {
		minTTL = 60 // 默认最小 60 秒
	}
	if maxTTL <= 0 {
		maxTTL = 86400 // 默认最大 86400 秒（24小时）
	}

	effective := originalTTL
	if effective < uint32(minTTL) {
		effective = uint32(minTTL)
	}
	if effective > uint32(maxTTL) {
		effective = uint32(maxTTL)
	}
	return effective
}

// negativeTTL 负缓存 TTL（秒）
// NXDOMAIN (3) → 60s, SERVFAIL (2) → 30s, REFUSED (5) → 10s, 其他 → 5s
func negativeTTL(rcode int) uint32 {
	switch rcode {
	case dns.RcodeNameError: // NXDOMAIN
		return 60
	case dns.RcodeServerFailure: // SERVFAIL
		return 30
	case dns.RcodeRefused: // REFUSED
		return 10
	default:
		return 5
	}
}

// prefetchBackoff 计算预取退避时间
// 3 次失败后，退避时间逐步增加 5s→30s→120s
func prefetchBackoff(failCount int) time.Duration {
	switch failCount {
	case 0:
		return 0
	case 1:
		return 5 * time.Second
	case 2:
		return 30 * time.Second
	default:
		return 120 * time.Second
	}
}

func skipDNSWireName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		l := msg[off]
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + int(l)
	}
	return 0, false
}

func scanDNSWireTTLs(wire []byte, dst *cachedWirePayload) bool {
	if len(wire) < 12 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(wire[4:6]))
	an := int(binary.BigEndian.Uint16(wire[6:8]))
	ns := int(binary.BigEndian.Uint16(wire[8:10]))
	ar := int(binary.BigEndian.Uint16(wire[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		next, ok := skipDNSWireName(wire, off)
		if !ok || next+4 > len(wire) {
			return false
		}
		off = next + 4
	}

	totalRR := an + ns + ar
	var ttlCount int
	var ansTTLCount int
	for i := 0; i < totalRR; i++ {
		next, ok := skipDNSWireName(wire, off)
		if !ok || next+10 > len(wire) {
			return false
		}
		rrType := binary.BigEndian.Uint16(wire[next : next+2])
		ttlOff := next + 4
		rdLen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		rdataEnd := next + 10 + rdLen
		if rdataEnd > len(wire) {
			return false
		}
		if rrType != dns.TypeOPT && rrType != dns.TypeTSIG {
			if ttlOff > 0xFFFF {
				return false
			}
			if ttlCount < cacheInlineTTLSlots {
				dst.ttlOffInline[ttlCount] = uint16(ttlOff)
			} else {
				dst.ttlOffExtra = append(dst.ttlOffExtra, uint16(ttlOff))
			}
			ttlCount++
			if i < an {
				ansTTLCount++
			}
		}
		off = rdataEnd
	}
	dst.ttlOffCount = uint16(ttlCount)
	dst.answerTTLCount = uint16(ansTTLCount)
	return true
}

func packCachedWirePayload(key CacheKey, resp *DnsResponse) cachedWirePayload {
	if resp == nil {
		return cachedWirePayload{isNil: true}
	}
	p := cachedWirePayload{
		rcode:    resp.Rcode,
		origTTL:  resp.TTL,
		upstream: resp.Upstream,
		proxyTag: resp.ProxyTag,
	}

	var src dns.Msg
	if resp.RawMsg != nil {
		src = *resp.RawMsg
	} else {
		qname := key.Name
		if qname == "" {
			qname = "."
		}
		src.SetQuestion(dns.Fqdn(qname), uint16(key.QType))
		src.Response = true
		src.Rcode = resp.Rcode
		src.RecursionAvailable = true
		src.Answer = resp.Answer
		src.Ns = resp.Authority
		src.Extra = resp.Additional
	}

	// Strip upstream OPT pseudo-records (including internal loop tokens) before
	// caching; client-matching OPT is synthesized on response.
	hasOPT := false
	for _, rr := range src.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			hasOPT = true
			break
		}
	}
	if hasOPT {
		filtered := make([]dns.RR, 0, len(src.Extra)-1)
		for _, rr := range src.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				filtered = append(filtered, rr)
			}
		}
		src.Extra = filtered
	}

	for _, section := range [][]dns.RR{src.Answer, src.Ns, src.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeRRSIG {
				p.hasRRSIG = true
				break
			}
		}
		if p.hasRRSIG {
			break
		}
	}

	src.Compress = true
	wire, err := src.Pack()
	if err != nil || !scanDNSWireTTLs(wire, &p) {
		// Fall back to keeping a cloned response if packing fails on unusual records.
		p.fallbackResp = cloneCachedFallback(resp)
		return p
	}
	p.wire = wire
	return p
}

func cloneCachedFallback(resp *DnsResponse) *DnsResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	if resp.RawMsg != nil {
		cp.RawMsg = resp.RawMsg.Copy()
		cp.Answer = cp.RawMsg.Answer
		cp.Authority = cp.RawMsg.Ns
		cp.Additional = cp.RawMsg.Extra
	} else {
		cp.Answer = copyRRs(resp.Answer)
		cp.Authority = copyRRs(resp.Authority)
		cp.Additional = copyRRs(resp.Additional)
	}
	return &cp
}

func patchWireTTLs(buf []byte, p *cachedWirePayload, elapsedSec, minTTL uint32) uint32 {
	minAnsTTL := p.origTTL
	hasAns := p.answerTTLCount > 0
	for i := 0; i < int(p.ttlOffCount); i++ {
		off := int(p.ttlOffsetAt(i))
		orig := binary.BigEndian.Uint32(buf[off : off+4])
		var ttl uint32
		if orig > elapsedSec {
			ttl = orig - elapsedSec
		}
		if ttl < minTTL {
			ttl = minTTL
		}
		binary.BigEndian.PutUint32(buf[off:off+4], ttl)
		if i < int(p.answerTTLCount) {
			if i == 0 || ttl < minAnsTTL {
				minAnsTTL = ttl
			}
		}
	}
	if !hasAns {
		return p.origTTL
	}
	return minAnsTTL
}

// wireQuestionMatches reports whether the single uncompressed question at offset
// 12 in wire matches q byte-for-byte (including ASCII case for 0x20 preservation).
func wireQuestionMatches(wire []byte, q dns.Question) bool {
	if len(wire) < 17 || binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return false
	}
	name := q.Name
	off := 12
	pos := 0
	if name == "." {
		if wire[off] != 0 {
			return false
		}
		off++
	} else {
		for {
			if off >= len(wire) {
				return false
			}
			labelLen := int(wire[off])
			off++
			if labelLen == 0 {
				break
			}
			if labelLen&0xC0 != 0 || off+labelLen > len(wire) {
				return false
			}
			if pos+labelLen > len(name) {
				return false
			}
			for i := 0; i < labelLen; i++ {
				if wire[off+i] != name[pos+i] {
					return false
				}
			}
			off += labelLen
			pos += labelLen
			if pos < len(name) {
				if name[pos] != '.' {
					return false
				}
				pos++
			}
		}
		if pos != len(name) {
			return false
		}
	}
	if off+4 > len(wire) {
		return false
	}
	return binary.BigEndian.Uint16(wire[off:off+2]) == q.Qtype &&
		binary.BigEndian.Uint16(wire[off+2:off+4]) == q.Qclass
}

func resolveCacheMinTTL(configuredMinTTL int) uint32 {
	if configuredMinTTL > 0 {
		return uint32(configuredMinTTL)
	}
	return uint32(DefaultMinTTL)
}

func buildDirectWireReply(p *cachedWirePayload, req *dns.Msg, maxWireLen int, elapsed time.Duration, configuredMinTTL int) ([]byte, *[]byte, bool) {
	if len(p.wire) < 12 || p.hasRRSIG || req == nil || req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 {
		return nil, nil, false
	}
	if !wireQuestionMatches(p.wire, req.Question[0]) {
		return nil, nil, false
	}

	clientOpt := req.IsEdns0()
	needLen := len(p.wire)
	var udpSize uint16
	if clientOpt != nil {
		needLen += 11
		udpSize = clientOpt.UDPSize()
		if udpSize < dns.MinMsgSize {
			udpSize = dns.MinMsgSize
		}
	}
	if maxWireLen > 0 && needLen > maxWireLen {
		return nil, nil, false
	}

	var bp *[]byte
	var buf []byte
	if needLen <= wireReplyPoolBufCap {
		bp = dnsWireReplyPool.Get().(*[]byte)
		buf = (*bp)[:needLen]
	} else {
		buf = make([]byte, needLen)
	}
	copy(buf, p.wire)

	binary.BigEndian.PutUint16(buf[0:2], req.Id)
	if req.RecursionDesired {
		buf[2] |= 0x01
	} else {
		buf[2] &^= 0x01
	}

	var elapsedSec uint32
	if elapsed > 0 {
		elapsedSec = uint32(elapsed / time.Second)
	}
	patchWireTTLs(buf, p, elapsedSec, resolveCacheMinTTL(configuredMinTTL))

	if clientOpt != nil {
		arCount := binary.BigEndian.Uint16(buf[10:12]) + 1
		binary.BigEndian.PutUint16(buf[10:12], arCount)
		opt := buf[len(p.wire):]
		opt[0] = 0x00 // root name "."
		opt[1] = 0x00
		opt[2] = 0x29 // TypeOPT (41)
		binary.BigEndian.PutUint16(opt[3:5], udpSize)
		opt[5] = 0x00 // extended RCODE
		opt[6] = 0x00 // EDNS version 0
		if clientOpt.Do() {
			opt[7] = 0x80 // DO bit
		} else {
			opt[7] = 0x00
		}
		opt[8] = 0x00
		opt[9] = 0x00
		opt[10] = 0x00
	}
	return buf, bp, true
}

func materializeCachedResponse(p *cachedWirePayload, elapsed time.Duration, configuredMinTTL int) *DnsResponse {
	if p.isNil {
		return nil
	}
	if p.fallbackResp != nil {
		return copyCachedResponse(p.fallbackResp, elapsed, configuredMinTTL)
	}
	if len(p.wire) == 0 {
		return nil
	}

	var stackBuf [512]byte
	var buf []byte
	if len(p.wire) <= len(stackBuf) {
		buf = stackBuf[:len(p.wire)]
	} else {
		buf = make([]byte, len(p.wire))
	}
	copy(buf, p.wire)

	var elapsedSec uint32
	if elapsed > 0 {
		elapsedSec = uint32(elapsed / time.Second)
	}
	minAnsTTL := patchWireTTLs(buf, p, elapsedSec, resolveCacheMinTTL(configuredMinTTL))

	m := new(dns.Msg)
	if err := m.Unpack(buf); err != nil {
		return nil
	}
	return &DnsResponse{
		RawMsg:      m,
		Rcode:       m.Rcode,
		Answer:      m.Answer,
		Authority:   m.Ns,
		Additional:  m.Extra,
		TTL:         minAnsTTL,
		Upstream:    p.upstream,
		ProxyTag:    p.proxyTag,
		Cached:      true,
		ownedRawMsg: true,
	}
}

// Get 获取缓存条目
// 返回缓存的响应和是否命中。如果条目不存在或已过期，返回 nil, false。
func (c *DnsCache) Get(key CacheKey) (*DnsResponse, bool) {
	resp, hit, _ := c.getWithPrefetch(key)
	return resp, hit
}

// getWithPrefetch performs cache lookup and optional prefetch eligibility check
// under a single lock acquisition, and materializes the DNS message outside the lock.
func (c *DnsCache) getWithPrefetch(key CacheKey) (*DnsResponse, bool, bool) {
	return c.getForQueryWithPrefetch(key, nil, false)
}

func buildCachedReply(payload *cachedWirePayload, query *DnsQuery, allowWireFastPath bool, elapsed time.Duration, minTTL int) *DnsResponse {
	if allowWireFastPath && query != nil && query.rawReq != nil {
		if wireBuf, poolBuf, ok := buildDirectWireReply(payload, query.rawReq, query.maxWireLen, elapsed, minTTL); ok {
			return &DnsResponse{
				Rcode:       payload.rcode,
				Upstream:    payload.upstream,
				ProxyTag:    payload.proxyTag,
				Cached:      true,
				wireReply:   wireBuf,
				wirePoolBuf: poolBuf,
			}
		}
	}
	return materializeCachedResponse(payload, elapsed, minTTL)
}

func (c *DnsCache) pushFrontLocked(e *CacheEntry) {
	e.prev = nil
	e.next = c.head
	if c.head != nil {
		c.head.prev = e
	} else {
		c.tail = e
	}
	c.head = e
	c.count++
}

func (c *DnsCache) moveToFrontLocked(e *CacheEntry) {
	if c.head == e {
		return
	}
	if e.prev != nil {
		e.prev.next = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if c.tail == e {
		c.tail = e.prev
	}
	e.prev = nil
	e.next = c.head
	if c.head != nil {
		c.head.prev = e
	} else {
		c.tail = e
	}
	c.head = e
}

func (c *DnsCache) removeEntryLocked(e *CacheEntry) {
	delete(c.entries, e.Key)
	if e.prev != nil {
		e.prev.next = e.next
	} else if c.head == e {
		c.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if c.tail == e {
		c.tail = e.prev
	}
	e.prev = nil
	e.next = nil
	c.count--
}

func (c *DnsCache) getForQueryWithPrefetch(key CacheKey, query *DnsQuery, allowWireFastPath bool) (*DnsResponse, bool, bool) {
	now := cacheNowMono()

	// Fast path under RLock: misses, and non-expired hits already in the front
	// window that do not trigger prefetch, avoid write-lock contention entirely.
	c.mu.RLock()
	entry, ok := c.entries[key]
	if !ok {
		c.mu.RUnlock()
		c.statMisses.Add(1)
		return nil, false, false
	}
	if now <= entry.expiresMono {
		wantPrefetch := c.config.Prefetch && shouldPrefetchAt(entry, c.config, now)
		if !wantPrefetch && (entry == c.head || (c.frontWindow > 0 && c.writeSeq.Load()-entry.promotedSeq.Load() < c.frontWindow)) {
			payload := entry.payload
			elapsed := time.Duration(now - entry.storedMono)
			minTTL := c.config.MinTTL
			c.statHits.Add(1)
			c.mu.RUnlock()
			return buildCachedReply(&payload, query, allowWireFastPath, elapsed, minTTL), true, false
		}
	}
	c.mu.RUnlock()

	c.mu.Lock()
	entry, ok = c.entries[key]
	if !ok {
		c.mu.Unlock()
		c.statMisses.Add(1)
		return nil, false, false
	}

	now = cacheNowMono()
	if now > entry.expiresMono {
		c.removeEntryLocked(entry)
		c.mu.Unlock()
		c.statMisses.Add(1)
		return nil, false, false
	}

	c.moveToFrontLocked(entry)
	entry.promotedSeq.Store(c.writeSeq.Add(1))
	c.statHits.Add(1)

	payload := entry.payload
	elapsed := time.Duration(now - entry.storedMono)
	minTTL := c.config.MinTTL
	needPrefetch := false
	if c.config.Prefetch && shouldPrefetchAt(entry, c.config, now) {
		entry.Prefetching = true
		c.statPrefetchCnt.Add(1)
		needPrefetch = true
	}
	c.mu.Unlock()

	return buildCachedReply(&payload, query, allowWireFastPath, elapsed, minTTL), true, needPrefetch
}

func copyCachedResponse(response *DnsResponse, elapsed time.Duration, configuredMinTTL int) *DnsResponse {
	resp := *response
	if response.RawMsg != nil {
		resp.RawMsg = response.RawMsg.Copy()
		resp.Answer = resp.RawMsg.Answer
		resp.Authority = resp.RawMsg.Ns
		resp.Additional = resp.RawMsg.Extra
	} else {
		resp.Answer = copyRRs(response.Answer)
		resp.Authority = copyRRs(response.Authority)
		resp.Additional = copyRRs(response.Additional)
	}

	minTTL := resolveCacheMinTTL(configuredMinTTL)
	var elapsedSeconds uint32
	if elapsed > 0 {
		elapsedSeconds = uint32(elapsed / time.Second)
	}
	decreaseRecordTTLs(resp.Answer, elapsedSeconds, minTTL)
	decreaseRecordTTLs(resp.Authority, elapsedSeconds, minTTL)
	decreaseRecordTTLs(resp.Additional, elapsedSeconds, minTTL)
	if len(resp.Answer) > 0 {
		resp.TTL = resp.Answer[0].Header().Ttl
		for _, rr := range resp.Answer[1:] {
			if rr.Header().Ttl < resp.TTL {
				resp.TTL = rr.Header().Ttl
			}
		}
	}
	resp.Cached = true
	resp.ownedRawMsg = true
	return &resp
}

func copyRRs(records []dns.RR) []dns.RR {
	if len(records) == 0 {
		return nil
	}
	copied := make([]dns.RR, len(records))
	for i, rr := range records {
		copied[i] = dns.Copy(rr)
	}
	return copied
}

func decreaseRecordTTLs(records []dns.RR, elapsed, minTTL uint32) {
	for _, rr := range records {
		header := rr.Header()
		if header.Rrtype == dns.TypeOPT || header.Rrtype == dns.TypeTSIG {
			continue
		}
		if header.Ttl > elapsed {
			header.Ttl -= elapsed
		} else {
			header.Ttl = 0
		}
		if header.Ttl < minTTL {
			header.Ttl = minTTL
		}
	}
}

// pruneExpiredTailLocked removes up to maxChecks expired entries scanning from
// the LRU tail without counting TTL expiration as a capacity eviction.
func (c *DnsCache) pruneExpiredTailLocked(now int64, maxChecks int) int {
	removed := 0
	checked := 0
	for entry := c.tail; entry != nil && checked < maxChecks; checked++ {
		prev := entry.prev
		if now > entry.expiresMono {
			c.removeEntryLocked(entry)
			removed++
		}
		entry = prev
	}
	return removed
}

// PruneExpired removes all currently expired entries from the cache.
func (c *DnsCache) PruneExpired() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := cacheNowMono()
	removed := 0
	for entry := c.tail; entry != nil; {
		prev := entry.prev
		if now > entry.expiresMono {
			c.removeEntryLocked(entry)
			removed++
		}
		entry = prev
	}
	return removed
}

// Set 设置缓存条目
// 如果键已存在则更新；否则添加新条目。超过最大容量时优先清理过期尾部条目，再淘汰最久未使用的条目。
func (c *DnsCache) Set(key CacheKey, resp *DnsResponse, originalTTL uint32) {
	if resp != nil && !c.config.NegativeCache {
		switch resp.Rcode {
		case dns.RcodeNameError, dns.RcodeServerFailure, dns.RcodeRefused:
			return
		}
	}

	// Pack wire payload outside the cache mutex to minimize lock hold time.
	payload := packCachedWirePayload(key, resp)

	c.mu.Lock()
	defer c.mu.Unlock()

	now := cacheNowMono()

	// 如果键已存在，更新旧条目
	if entry, ok := c.entries[key]; ok {
		c.moveToFrontLocked(entry)

		// 重置预取状态
		entry.Prefetching = false

		// 如果是成功响应，重置预取失败计数
		if resp != nil && resp.Rcode == dns.RcodeSuccess {
			entry.PrefetchFailCount = 0
			entry.PrefetchBackoff = 0
		}

		// 计算生效 TTL
		entry.payload = payload
		entry.OriginalTTL = originalTTL
		entry.storedMono = now
		entry.EffectiveTTL = computeEffectiveTTL(resp, originalTTL, c.config)
		entry.expiresMono = now + int64(time.Duration(entry.EffectiveTTL)*time.Second)
		entry.Negative = resp != nil && resp.Rcode != dns.RcodeSuccess
		entry.promotedSeq.Store(c.writeSeq.Add(1))
		return
	}

	// Reclaim expired LRU-tail entries in bounded O(1) work before adding/evicting.
	c.pruneExpiredTailLocked(now, cacheExpiredTailProbe)

	// 计算生效 TTL
	effectiveTTL := computeEffectiveTTL(resp, originalTTL, c.config)
	negative := resp != nil && resp.Rcode != dns.RcodeSuccess

	entry := &CacheEntry{
		Key:          key,
		payload:      payload,
		OriginalTTL:  originalTTL,
		EffectiveTTL: effectiveTTL,
		storedMono:   now,
		expiresMono:  now + int64(time.Duration(effectiveTTL)*time.Second),
		Negative:     negative,
	}
	entry.promotedSeq.Store(c.writeSeq.Add(1))

	c.pushFrontLocked(entry)
	c.entries[key] = entry

	// LRU 淘汰：超过最大容量时淘汰最久未使用的条目
	if c.count > c.maxSize && c.tail != nil {
		c.removeEntryLocked(c.tail)
		c.statEvictions.Add(1)
	}
}

// computeEffectiveTTL 根据响应类型计算生效 TTL
// 成功响应使用 min/max 钳制；负响应使用独立的负缓存 TTL
func computeEffectiveTTL(resp *DnsResponse, originalTTL uint32, config *CacheConfig) uint32 {
	if resp != nil && resp.Rcode != dns.RcodeSuccess {
		return negativeTTL(resp.Rcode)
	}
	return calculateEffectiveTTL(originalTTL, config.MinTTL, config.MaxTTL)
}

// Remove 从缓存中移除指定键的条目
func (c *DnsCache) Remove(key CacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if entry, ok := c.entries[key]; ok {
		c.removeEntryLocked(entry)
	}
}

// Clear 清空所有缓存条目
func (c *DnsCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries = make(map[CacheKey]*CacheEntry)
	c.head = nil
	c.tail = nil
	c.count = 0
}

// Stats 返回缓存统计信息的快照
func (c *DnsCache) Stats() CacheStats {
	c.mu.RLock()
	size := c.count
	c.mu.RUnlock()

	hits := c.statHits.Value()
	misses := c.statMisses.Value()
	s := CacheStats{
		Size:        size,
		Hits:        hits,
		Misses:      misses,
		Evictions:   c.statEvictions.Value(),
		PrefetchCnt: c.statPrefetchCnt.Value(),
	}
	total := hits + misses
	if total > 0 {
		s.HitRate = float64(hits) / float64(total)
	}
	return s
}

// ShouldPrefetch 判断是否需要预取
// 策略：TTL 剩余低于 10% 或低于 PrefetchThreshold 秒时触发
func (c *DnsCache) ShouldPrefetch(key CacheKey) bool {
	if !c.config.Prefetch {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[key]
	if !ok {
		return false
	}

	return shouldPrefetchAt(entry, c.config, cacheNowMono())
}

// shouldPrefetch 判断条目是否需要预取（内部方法，不持有锁）
func shouldPrefetch(entry *CacheEntry, config *CacheConfig) bool {
	return shouldPrefetchAt(entry, config, cacheNowMono())
}

func shouldPrefetchAt(entry *CacheEntry, config *CacheConfig, now int64) bool {
	if !config.Prefetch {
		return false
	}

	if entry.Prefetching {
		return false // 已在预取中，避免重复
	}

	// 预取失败退避检查
	if entry.PrefetchFailCount >= 3 {
		// 超过 3 次失败，不再自动触发预取
		return false
	}

	// 检查退避期是否已过
	backoff := prefetchBackoff(entry.PrefetchFailCount)
	if backoff > 0 && entry.lastPrefetchFailMono > 0 && time.Duration(now-entry.lastPrefetchFailMono) < backoff {
		return false
	}

	remaining := time.Duration(entry.expiresMono - now)
	totalTTL := time.Duration(entry.expiresMono - entry.storedMono)

	// TTL 剩余低于 10%
	if totalTTL > 0 && remaining < totalTTL/10 {
		return true
	}

	// TTL 剩余低于阈值（默认 30 秒）
	threshold := config.PrefetchThreshold
	if threshold <= 0 {
		threshold = 30
	}
	if remaining < time.Duration(threshold)*time.Second {
		return true
	}

	return false
}

// SetPrefetching 设置条目的预取状态
func (c *DnsCache) SetPrefetching(key CacheKey, status bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		return
	}

	entry.Prefetching = status
	if status {
		c.statPrefetchCnt.Add(1)
	}
}

// RecordPrefetchFailure 记录预取失败并更新退避状态
func (c *DnsCache) RecordPrefetchFailure(key CacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		return
	}

	entry.PrefetchFailCount++
	entry.lastPrefetchFailMono = cacheNowMono()
	entry.Prefetching = false
	entry.PrefetchBackoff = prefetchBackoff(entry.PrefetchFailCount)
}

// RecordPrefetchSuccess 记录预取成功并重置退避状态
func (c *DnsCache) RecordPrefetchSuccess(key CacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		return
	}

	entry.PrefetchFailCount = 0
	entry.PrefetchBackoff = 0
	entry.Prefetching = false
}

// Len 返回当前缓存条目数
func (c *DnsCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.count
}

// Keys 返回所有缓存键的列表（用于调试和监控）
func (c *DnsCache) Keys() []CacheKey {
	c.mu.RLock()
	defer c.mu.RUnlock()

	keys := make([]CacheKey, 0, len(c.entries))
	for k := range c.entries {
		keys = append(keys, k)
	}
	return keys
}
