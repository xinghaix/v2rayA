package dns

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

// DnsHandler processes incoming DNS queries and returns responses.
// It uses the Router to determine which upstream to query, and the
// UpstreamManager to send queries to upstream DNS servers.
type DnsHandler struct {
	timeout  time.Duration
	module   *DnsModule
	inflight singleflight.Group
}

type inflightOutcome struct {
	resp *DnsResponse
	rtt  time.Duration
}

func cloneOwnedDnsResponse(response *DnsResponse) *DnsResponse {
	if response == nil {
		return nil
	}
	cp := *response
	if response.RawMsg != nil {
		cp.RawMsg = response.RawMsg.Copy()
		cp.Answer = cp.RawMsg.Answer
		cp.Authority = cp.RawMsg.Ns
		cp.Additional = cp.RawMsg.Extra
	} else {
		cp.Answer = copyRRs(response.Answer)
		cp.Authority = copyRRs(response.Authority)
		cp.Additional = copyRRs(response.Additional)
	}
	cp.ownedRawMsg = true
	return &cp
}

func buildSingleflightKey(key CacheKey) string {
	var b strings.Builder
	b.Grow(len(key.UpstreamAddr) + len(key.ProxyTag) + len(key.Name) + 12)
	b.WriteString(key.UpstreamAddr)
	b.WriteByte('|')
	b.WriteString(key.ProxyTag)
	b.WriteByte('|')
	b.WriteString(key.Name)
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(key.QType), 10))
	return b.String()
}

// prefetchAsync 异步执行预取，后台刷新缓存条目
func (h *DnsHandler) prefetchAsync(ctx context.Context, upstream *UpstreamInstance,
	upstreamMgr *UpstreamManager, query *DnsQuery, key CacheKey) {

	if upstream == nil || upstreamMgr == nil {
		h.module.cache.SetPrefetching(key, false)
		return
	}

	if h.module.metrics != nil {
		h.module.metrics.RecordPrefetch()
	}

	if dnsDebugEnabled {
		dnsLogf("[dns] prefetch: %s %s via %s (tag=%s)",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, upstream.ProxyTag)
	}

	resp, err := upstreamMgr.Exchange(upstream, query)
	if err != nil {
		log.Printf("[dns] prefetch error for %s %s: %v",
			dns.Type(uint16(query.QType)).String(), query.Name, err)
		h.module.cache.RecordPrefetchFailure(key)
		return
	}

	if resp == nil {
		h.module.cache.RecordPrefetchFailure(key)
		return
	}

	h.module.cache.Set(key, resp, resp.TTL)
	h.module.cache.RecordPrefetchSuccess(key)

	if dnsDebugEnabled {
		dnsLogf("[dns] prefetch completed: %s %s via %s",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr)
	}
}

// buildCacheKey 构建完整的缓存键（路由后已知上游和代理渠道）
func buildCacheKey(query *DnsQuery, upstream *UpstreamInstance) CacheKey {
	proxyTag := "direct"
	if upstream != nil && upstream.ProxyTag != "" {
		proxyTag = upstream.ProxyTag
	}
	upstreamAddr := ""
	if upstream != nil {
		upstreamAddr = upstream.Addr
	}
	return CacheKey{
		UpstreamAddr: upstreamAddr,
		ProxyTag:     proxyTag,
		Name:         asciiLower(query.Name),
		QType:        query.QType,
	}
}

// NewDnsHandler creates a new DnsHandler with the given timeout and module reference.
func NewDnsHandler(timeout time.Duration, module *DnsModule) *DnsHandler {
	return &DnsHandler{
		timeout: timeout,
		module:  module,
	}
}

// HandleQuery processes a DNS query by routing it through the router
// and sending it to the appropriate upstream server.
func (h *DnsHandler) HandleQuery(ctx context.Context, query *DnsQuery) (*DnsResponse, error) {
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("dns handler: context cancelled: %w", ctx.Err())
	default:
	}

	if dnsDebugEnabled {
		clientIP := "unknown"
		if query.ClientIP != nil {
			clientIP = query.ClientIP.String()
		}
		dnsLogf("[dns] query: %s %s from %s", QTypeToString(query.QType), query.Name, clientIP)
	}

	module := h.module
	if module == nil {
		log.Printf("[dns] no module configured, returning stub response for %s", query.Name)
		return h.buildStubResponse(query), nil
	}

	router, upstreamMgr := module.getComponents()

	module.statTotalQueries.Add(1)

	var result *RouteResult
	if router != nil {
		result = router.Route(query)
	} else {
		result = &RouteResult{
			Action: "route",
			Policy: "single",
		}
	}

	switch result.Action {
	case "reject":
		return h.handleReject(query, module, result)

	case "bypass":
		return h.handleBypass(query, module, result, upstreamMgr)

	default: // "route"
		return h.handleRoute(ctx, query, module, result, upstreamMgr)
	}
}

// handleRoute sends the query to the matched upstream server.
func (h *DnsHandler) handleRoute(ctx context.Context, query *DnsQuery, module *DnsModule,
	result *RouteResult, upstreamMgr *UpstreamManager) (*DnsResponse, error) {

	upstreamID := result.UpstreamID
	var upstream *UpstreamInstance

	if upstreamMgr != nil && upstreamID != "" {
		var ok bool
		upstream, ok = upstreamMgr.GetUpstream(upstreamID)
		if !ok {
			log.Printf("[dns] upstream %q not found, using default", upstreamID)
		}
	}

	if upstream == nil && upstreamMgr != nil {
		for _, u := range module.config.Upstreams {
			if !u.Bootstrap {
				upstream, _ = upstreamMgr.GetUpstream(u.ID)
				if upstream == nil {
					upstream, _ = upstreamMgr.GetUpstream(u.Addr)
				}
				break
			}
		}
		if upstream == nil && len(module.config.Upstreams) > 0 {
			u := module.config.Upstreams[0]
			upstream, _ = upstreamMgr.GetUpstream(u.ID)
			if upstream == nil {
				upstream, _ = upstreamMgr.GetUpstream(u.Addr)
			}
		}
	}

	if upstream == nil || upstreamMgr == nil {
		log.Printf("[dns] no upstream available for %s %s, returning stub", QTypeToString(query.QType), query.Name)
		return h.buildStubResponse(query), nil
	}

	cacheKey := buildCacheKey(query, upstream)

	if module.metrics != nil {
		module.metrics.RecordQuery(query, upstreamID)
		module.metrics.RecordAction("route")
		if result.RuleID != "" {
			module.metrics.RecordRuleHit(result.RuleID)
		}
	}

	proxyInfo := upstream.ProxyTag
	if proxyInfo == "" {
		proxyInfo = "direct"
	}
	if dnsDebugEnabled {
		ruleInfo := ""
		if result.RuleID != "" {
			ruleInfo = fmt.Sprintf(" rule(%s)", result.RuleID)
		}
		dnsLogf("[dns] route: %s %s → %s(%s)%s action(route)",
			QTypeToString(query.QType), query.Name, upstreamID, proxyInfo, ruleInfo)
	}

	cache := module.cache
	if cache != nil {
		if cached, ok, needPrefetch := cache.getWithPrefetch(cacheKey); ok {
			if dnsDebugEnabled {
				dnsLogf("[dns] cache-hit: %s %s", QTypeToString(query.QType), query.Name)
			}

			module.statCacheHits.Add(1)

			if module.metrics != nil {
				module.metrics.RecordCacheHit()
			}

			if needPrefetch {
				go h.prefetchAsync(ctx, upstream, upstreamMgr, query, cacheKey)
			}

			return cached, nil
		}

		if dnsDebugEnabled {
			dnsLogf("[dns] cache-miss: %s %s", QTypeToString(query.QType), query.Name)
		}

		module.statCacheMisses.Add(1)

		if module.metrics != nil {
			module.metrics.RecordCacheMiss()
		}
	}

	canCoalesce := !query.IsBootstrap && !shouldAttachECS(query.ClientIP)
	var (
		resp   *DnsResponse
		rtt    time.Duration
		err    error
		shared bool
	)

	if canCoalesce {
		val, sfErr, sfShared := h.inflight.Do(buildSingleflightKey(cacheKey), func() (interface{}, error) {
			start := time.Now()
			r, exchErr := upstreamMgr.Exchange(upstream, query)
			elapsed := time.Since(start)
			if exchErr != nil {
				return nil, exchErr
			}
			if r != nil && cache != nil && !query.IsBootstrap {
				cache.Set(cacheKey, r, r.TTL)
			}
			return inflightOutcome{resp: r, rtt: elapsed}, nil
		})
		err = sfErr
		shared = sfShared
		if err == nil && val != nil {
			out := val.(inflightOutcome)
			resp = out.resp
			rtt = out.rtt
		}
	} else {
		start := time.Now()
		resp, err = upstreamMgr.Exchange(upstream, query)
		rtt = time.Since(start)
		if err == nil && resp != nil && cache != nil && !query.IsBootstrap {
			cache.Set(cacheKey, resp, resp.TTL)
		}
	}

	if err != nil {
		log.Printf("[dns] error: %s %s: %v", upstream.Addr, query.Name, err)

		module.stats.mu.Lock()
		module.stats.RoutedQueries[upstreamID]++
		module.stats.mu.Unlock()

		if module.metrics != nil {
			module.metrics.RecordError(upstreamID, err)
		}

		return nil, fmt.Errorf("dns handler: upstream error: %w", err)
	}

	if resp == nil {
		log.Printf("[dns] empty response for %s %s", QTypeToString(query.QType), query.Name)
		return h.buildStubResponse(query), nil
	}

	if dnsDebugEnabled {
		dnsLogf("[dns] upstream: %s via %s (rtt=%dms)",
			upstream.Addr, proxyInfo, rtt.Milliseconds())
	}

	totalQ := module.statTotalQueries.Load()
	module.stats.mu.Lock()
	module.stats.RoutedQueries[upstreamID]++
	module.stats.AvgRTT = updateAvgRTT(module.stats.AvgRTT, rtt, totalQ)
	module.stats.mu.Unlock()

	if module.metrics != nil {
		module.metrics.RecordResponse(resp, rtt)
	}

	if shared {
		return cloneOwnedDnsResponse(resp), nil
	}
	if cache == nil || query.IsBootstrap {
		resp.ownedRawMsg = true
	}
	return resp, nil
}

// handleReject returns a REFUSED response for rejected queries.
func (h *DnsHandler) handleReject(query *DnsQuery, module *DnsModule, result *RouteResult) (*DnsResponse, error) {
	if dnsDebugEnabled {
		dnsLogf("[dns] reject: %s %s (rule=%s)", QTypeToString(query.QType), query.Name, result.RuleID)
	}

	module.statRejectedQueries.Add(1)

	if module.metrics != nil {
		module.metrics.RecordQuery(query, "")
		module.metrics.RecordAction("reject")
		if result.RuleID != "" {
			module.metrics.RecordRuleHit(result.RuleID)
		}
	}

	return h.buildRefused(query), nil
}

// handleBypass handles bypass queries — sends directly without proxy routing.
func (h *DnsHandler) handleBypass(query *DnsQuery, module *DnsModule, result *RouteResult,
	upstreamMgr *UpstreamManager) (*DnsResponse, error) {

	if dnsDebugEnabled {
		dnsLogf("[dns] bypass: %s %s (rule=%s)", QTypeToString(query.QType), query.Name, result.RuleID)
	}

	module.statBypassedQueries.Add(1)

	var upstream *UpstreamInstance
	if upstreamMgr != nil {
		upstreamID := result.UpstreamID
		if upstreamID != "" {
			upstream, _ = upstreamMgr.GetUpstream(upstreamID)
		}
		if upstream == nil {
			for _, u := range module.config.Upstreams {
				if !u.Bootstrap {
					upstream, _ = upstreamMgr.GetUpstream(u.ID)
					if upstream == nil {
						upstream, _ = upstreamMgr.GetUpstream(u.Addr)
					}
					break
				}
			}
		}
	}

	if upstream == nil || upstreamMgr == nil {
		return h.buildStubResponse(query), nil
	}

	if module.metrics != nil {
		module.metrics.RecordQuery(query, result.UpstreamID)
		module.metrics.RecordAction("bypass")
		if result.RuleID != "" {
			module.metrics.RecordRuleHit(result.RuleID)
		}
	}

	start := time.Now()
	resp, err := upstreamMgr.Exchange(upstream, query)
	rtt := time.Since(start)

	if err != nil {
		log.Printf("[dns] error: %s %s: %v", upstream.Addr, query.Name, err)
		if module.metrics != nil {
			module.metrics.RecordError(result.UpstreamID, err)
		}
		return nil, fmt.Errorf("dns handler: bypass upstream error: %w", err)
	}

	if resp == nil {
		return h.buildStubResponse(query), nil
	}

	if dnsDebugEnabled {
		dnsLogf("[dns] upstream: %s:53 direct (rtt=%dms)",
			upstream.Addr, rtt.Milliseconds())
	}

	totalQ := module.statTotalQueries.Load()
	module.stats.mu.Lock()
	module.stats.RoutedQueries[upstream.ID]++
	module.stats.AvgRTT = updateAvgRTT(module.stats.AvgRTT, rtt, totalQ)
	module.stats.mu.Unlock()

	if module.metrics != nil {
		module.metrics.RecordResponse(resp, rtt)
	}
	resp.ownedRawMsg = true
	return resp, nil
}

// HandleQueryWithTimeout wraps HandleQuery with a timeout derived from the config.
func (h *DnsHandler) HandleQueryWithTimeout(query *DnsQuery, timeout time.Duration) (*DnsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return h.HandleQuery(ctx, query)
}

// buildStubResponse creates a minimal stub response echoing the query.
func (h *DnsHandler) buildStubResponse(query *DnsQuery) *DnsResponse {
	resp := &DnsResponse{
		Query:       *query,
		Rcode:       dns.RcodeSuccess,
		Upstream:    "stub",
		ProxyTag:    "direct",
		RTT:         0,
		Cached:      false,
		ownedRawMsg: true,
	}

	m := new(dns.Msg)
	m.SetQuestion(query.Name, uint16(query.QType))
	m.Response = true
	m.RecursionAvailable = true
	m.Rcode = dns.RcodeSuccess

	resp.RawMsg = m
	return resp
}

// buildRefused creates a REFUSED DNS response.
func (h *DnsHandler) buildRefused(query *DnsQuery) *DnsResponse {
	m := new(dns.Msg)
	m.SetQuestion(query.Name, uint16(query.QType))
	m.Response = true
	m.Rcode = dns.RcodeRefused

	return &DnsResponse{
		Query:       *query,
		RawMsg:      m,
		Rcode:       dns.RcodeRefused,
		Upstream:    "",
		ProxyTag:    "",
		RTT:         0,
		Cached:      false,
		ownedRawMsg: true,
	}
}

// updateAvgRTT updates the average RTT using exponential moving average.
func updateAvgRTT(current time.Duration, sample time.Duration, count int64) time.Duration {
	if count <= 1 {
		return sample
	}
	// Use weighted average: new = old * (n-1)/n + sample/n
	avg := int64(current)*(count-1)/count + int64(sample)/count
	return time.Duration(avg)
}

// QueryTypeFromString parses a DNS query type string (e.g., "A", "AAAA") to QueryType.
func QueryTypeFromString(s string) (QueryType, error) {
	s = strings.TrimSpace(s)
	switch strings.ToUpper(s) {
	case "A":
		return TypeA, nil
	case "AAAA":
		return TypeAAAA, nil
	case "CNAME":
		return TypeCNAME, nil
	case "TXT":
		return TypeTXT, nil
	case "MX":
		return TypeMX, nil
	case "SRV":
		return TypeSRV, nil
	case "NS":
		return TypeNS, nil
	case "PTR":
		return TypePTR, nil
	case "SOA":
		return TypeSOA, nil
	default:
		// Try to parse as numeric value.
		return 0, fmt.Errorf("unknown query type: %s", s)
	}
}
