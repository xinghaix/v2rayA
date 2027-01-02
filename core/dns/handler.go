package dns

import (
	"context"
	"fmt"
	"log"
	"net"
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
	resp       *DnsResponse
	rtt        time.Duration
	upstreamID string
	skipped    []string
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
	var ecsStr string
	if key.ECSSubnet.IsValid() {
		ecsStr = key.ECSSubnet.String()
	}
	var b strings.Builder
	b.Grow(len(key.UpstreamAddr) + len(key.ProxyTag) + len(key.Name) + len(ecsStr) + 13)
	b.WriteString(key.UpstreamAddr)
	b.WriteByte('|')
	b.WriteString(key.ProxyTag)
	b.WriteByte('|')
	b.WriteString(key.Name)
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(key.QType), 10))
	if ecsStr != "" {
		b.WriteByte('|')
		b.WriteString(ecsStr)
	}
	return b.String()
}

type multiUpstreamError struct {
	errs []error
}

func (e *multiUpstreamError) Error() string {
	parts := make([]string, len(e.errs))
	for i, err := range e.errs {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e *multiUpstreamError) Unwrap() []error {
	return e.errs
}

func joinUpstreamErrors(errs []error) error {
	filtered := errs[:0]
	for _, err := range errs {
		if err != nil {
			filtered = append(filtered, err)
		}
	}
	switch len(filtered) {
	case 0:
		return nil
	case 1:
		return filtered[0]
	default:
		return &multiUpstreamError{errs: filtered}
	}
}

func isRetryableUpstreamResponse(resp *DnsResponse) bool {
	if resp == nil {
		return true
	}
	switch resp.Rcode {
	case dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeFormatError, dns.RcodeNotImplemented:
		return true
	default:
		return false
	}
}

func resolveRouteUpstreams(result *RouteResult, module *DnsModule, upstreamMgr *UpstreamManager, buf *[8]*UpstreamInstance) []*UpstreamInstance {
	if upstreamMgr == nil {
		return nil
	}
	ids := result.UpstreamIDs
	if len(ids) == 0 && result.UpstreamID != "" {
		if u, ok := upstreamMgr.GetUpstream(result.UpstreamID); ok && u != nil {
			buf[0] = u
			return buf[:1]
		}
		log.Printf("[dns] upstream %q not found, skipping", result.UpstreamID)
	}

	var out []*UpstreamInstance
	if len(ids) > 0 {
		if len(ids) <= len(buf) {
			out = buf[:0]
		} else {
			out = make([]*UpstreamInstance, 0, len(ids))
		}
		for _, id := range ids {
			u, ok := upstreamMgr.GetUpstream(id)
			if !ok || u == nil {
				log.Printf("[dns] upstream %q not found, skipping", id)
				continue
			}
			dup := false
			for _, existing := range out {
				if existing == u {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			out = append(out, u)
		}
	}

	if len(out) == 0 && module != nil {
		for _, u := range module.config.Upstreams {
			if !u.Bootstrap {
				inst, _ := upstreamMgr.GetUpstream(u.ID)
				if inst == nil {
					inst, _ = upstreamMgr.GetUpstream(u.Addr)
				}
				if inst != nil {
					buf[0] = inst
					return buf[:1]
				}
				break
			}
		}
		if len(module.config.Upstreams) > 0 {
			u := module.config.Upstreams[0]
			inst, _ := upstreamMgr.GetUpstream(u.ID)
			if inst == nil {
				inst, _ = upstreamMgr.GetUpstream(u.Addr)
			}
			if inst != nil {
				buf[0] = inst
				return buf[:1]
			}
		}
	}
	return out
}

func buildGroupCacheKey(query *DnsQuery, upstreams []*UpstreamInstance, policy string) CacheKey {
	if len(upstreams) == 1 {
		return buildCacheKey(query, upstreams[0])
	}
	primary := upstreams[0]
	proxyTag := "direct"
	if primary != nil && primary.ProxyTag != "" {
		proxyTag = primary.ProxyTag
	}
	var ecsSubnet ECSSubnetKey
	if shouldAttachECS(query.ClientIP) {
		for _, u := range upstreams {
			if shouldSendUpstreamECS(u, query.ClientIP) {
				ecsSubnet = ecsSubnetKey(query.ClientIP)
				break
			}
		}
	}
	var b strings.Builder
	b.WriteString(policy)
	b.WriteByte(':')
	for i, u := range upstreams {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(u.Addr)
		b.WriteByte('|')
		if u.ProxyTag != "" {
			b.WriteString(u.ProxyTag)
		} else {
			b.WriteString("direct")
		}
	}
	return CacheKey{
		UpstreamAddr: b.String(),
		ProxyTag:     proxyTag,
		Name:         asciiLower(query.Name),
		QType:        query.QType,
		ECSSubnet:    ecsSubnet,
	}
}

func (h *DnsHandler) exchangeUpstreams(
	ctx context.Context,
	upstreams []*UpstreamInstance,
	policy string,
	query *DnsQuery,
	upstreamMgr *UpstreamManager,
	metrics *DnsMetrics,
) (*DnsResponse, time.Duration, string, []string, error) {
	if len(upstreams) == 0 || upstreamMgr == nil {
		return nil, 0, "", nil, nil
	}
	if len(upstreams) == 1 {
		u := upstreams[0]
		start := time.Now()
		resp, err := upstreamMgr.ExchangeContext(ctx, u, query, 2)
		rtt := time.Since(start)
		if err == nil && !isRetryableUpstreamResponse(resp) {
			u.recordSuccess()
		}
		return resp, rtt, u.ID, nil, err
	}

	if policy == "parallel" {
		return h.exchangeParallel(ctx, upstreams, query, upstreamMgr, metrics)
	}
	return h.exchangeFallback(ctx, upstreams, query, upstreamMgr, metrics)
}

func fallbackAttemptTimeout(ctx context.Context, remainingAttempts int) time.Duration {
	budget := 5 * time.Second
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 {
				budget = rem
			} else {
				return 50 * time.Millisecond
			}
		}
	}
	if remainingAttempts <= 1 {
		return budget
	}
	share := budget / time.Duration(remainingAttempts)
	const maxNonFinal = 2500 * time.Millisecond
	if share > maxNonFinal {
		share = maxNonFinal
	}
	if share < 200*time.Millisecond && budget > 200*time.Millisecond {
		share = 200 * time.Millisecond
	}
	return share
}

func (h *DnsHandler) exchangeFallback(
	ctx context.Context,
	upstreams []*UpstreamInstance,
	query *DnsQuery,
	upstreamMgr *UpstreamManager,
	metrics *DnsMetrics,
) (*DnsResponse, time.Duration, string, []string, error) {
	now := time.Now()
	ordered := make([]*UpstreamInstance, 0, len(upstreams))
	var cooled []*UpstreamInstance
	for _, u := range upstreams {
		if u.inCooldown(now) {
			cooled = append(cooled, u)
		} else {
			ordered = append(ordered, u)
		}
	}
	ordered = append(ordered, cooled...)

	var (
		lastResp       *DnsResponse
		lastRTT        time.Duration
		lastUpstreamID string
		errs           []error
		skipped        []string
	)
	totalStart := time.Now()
	for i, u := range ordered {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if len(errs) == 0 {
				errs = append(errs, ctxErr)
			}
			break
		}
		attemptTimeout := fallbackAttemptTimeout(ctx, len(ordered)-i)
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		start := time.Now()
		resp, err := upstreamMgr.ExchangeContext(attemptCtx, u, query, 1)
		rtt := time.Since(start)
		cancel()

		if err == nil && !isRetryableUpstreamResponse(resp) {
			u.recordSuccess()
			return resp, rtt, u.ID, skipped, nil
		}

		u.recordFailure()
		if i+1 < len(ordered) {
			skipped = append(skipped, u.Addr)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u.Addr, err))
			lastUpstreamID = u.ID
			if metrics != nil && i+1 < len(ordered) {
				metrics.RecordError(u.ID, err)
			}
			if dnsDebugEnabled {
				dnsLogf("[dns] fallback: %s %s failed on %s (%v), trying next upstream",
					QTypeToString(query.QType), query.Name, u.Addr, err)
			}
			continue
		}

		lastResp = resp
		lastRTT = rtt
		lastUpstreamID = u.ID
		if dnsDebugEnabled {
			dnsLogf("[dns] fallback: %s %s got rcode=%d from %s, trying next upstream",
				QTypeToString(query.QType), query.Name, resp.Rcode, u.Addr)
		}
	}

	if lastResp != nil {
		return lastResp, lastRTT, lastUpstreamID, skipped, nil
	}
	if lastUpstreamID == "" {
		lastUpstreamID = ordered[0].ID
	}
	return nil, time.Since(totalStart), lastUpstreamID, skipped, joinUpstreamErrors(errs)
}

func (h *DnsHandler) raceParallelWave(
	ctx context.Context,
	upstreams []*UpstreamInstance,
	query *DnsQuery,
	upstreamMgr *UpstreamManager,
	metrics *DnsMetrics,
	hasNextWave bool,
) (*DnsResponse, time.Duration, string, []string, []error) {
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	type raceResult struct {
		upstream *UpstreamInstance
		resp     *DnsResponse
		rtt      time.Duration
		err      error
	}

	ch := make(chan raceResult, len(upstreams))
	for _, u := range upstreams {
		upstream := u
		go func() {
			start := time.Now()
			resp, err := upstreamMgr.ExchangeContext(raceCtx, upstream, query, 1)
			ch <- raceResult{
				upstream: upstream,
				resp:     resp,
				rtt:      time.Since(start),
				err:      err,
			}
		}()
	}

	var (
		lastResp       *DnsResponse
		lastRTT        time.Duration
		lastUpstreamID string
		errs           []error
		skipped        []string
	)
	totalStart := time.Now()
	for received := 0; received < len(upstreams); received++ {
		select {
		case res := <-ch:
			if res.err == nil && !isRetryableUpstreamResponse(res.resp) {
				res.upstream.recordSuccess()
				cancelRace()
				return res.resp, res.rtt, res.upstream.ID, skipped, nil
			}
			if raceCtx.Err() == nil {
				res.upstream.recordFailure()
				skipped = append(skipped, res.upstream.Addr)
			}
			if res.err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", res.upstream.Addr, res.err))
				lastUpstreamID = res.upstream.ID
				if metrics != nil && (hasNextWave || received+1 < len(upstreams)) {
					metrics.RecordError(res.upstream.ID, res.err)
				}
			} else if res.resp != nil {
				lastResp = res.resp
				lastRTT = res.rtt
				lastUpstreamID = res.upstream.ID
			}
		case <-ctx.Done():
			cancelRace()
			if lastResp != nil {
				return lastResp, lastRTT, lastUpstreamID, skipped, nil
			}
			if lastUpstreamID == "" {
				lastUpstreamID = upstreams[0].ID
			}
			errs = append(errs, ctx.Err())
			return nil, time.Since(totalStart), lastUpstreamID, skipped, errs
		}
	}

	if lastResp != nil {
		return lastResp, lastRTT, lastUpstreamID, skipped, nil
	}
	if lastUpstreamID == "" {
		lastUpstreamID = upstreams[0].ID
	}
	return nil, time.Since(totalStart), lastUpstreamID, skipped, errs
}

func (h *DnsHandler) exchangeParallel(
	ctx context.Context,
	upstreams []*UpstreamInstance,
	query *DnsQuery,
	upstreamMgr *UpstreamManager,
	metrics *DnsMetrics,
) (*DnsResponse, time.Duration, string, []string, error) {
	now := time.Now()
	active := make([]*UpstreamInstance, 0, len(upstreams))
	var cooled []*UpstreamInstance
	for _, u := range upstreams {
		if u.inCooldown(now) {
			cooled = append(cooled, u)
		} else {
			active = append(active, u)
		}
	}
	// If every upstream is cooled down, race all of them so recovery can still occur.
	if len(active) == 0 {
		active = upstreams
		cooled = nil
	}

	totalStart := time.Now()
	waveCtx := ctx
	var waveCancel context.CancelFunc
	if len(cooled) > 0 {
		waveCtx, waveCancel = context.WithTimeout(ctx, fallbackAttemptTimeout(ctx, 2))
	}
	resp, rtt, usedID, skipped, errs := h.raceParallelWave(waveCtx, active, query, upstreamMgr, metrics, len(cooled) > 0)
	if waveCancel != nil {
		waveCancel()
	}
	if resp != nil && !isRetryableUpstreamResponse(resp) {
		return resp, rtt, usedID, skipped, nil
	}

	if len(cooled) > 0 && ctx.Err() == nil {
		resp2, rtt2, usedID2, skipped2, errs2 := h.raceParallelWave(ctx, cooled, query, upstreamMgr, metrics, false)
		skipped = append(skipped, skipped2...)
		if resp2 != nil {
			return resp2, rtt2, usedID2, skipped, nil
		}
		errs = append(errs, errs2...)
		if usedID2 != "" {
			usedID = usedID2
		}
	}

	if resp != nil {
		return resp, rtt, usedID, skipped, nil
	}
	if usedID == "" {
		usedID = active[0].ID
	}
	return nil, time.Since(totalStart), usedID, skipped, joinUpstreamErrors(errs)
}

// prefetchAsync 异步执行预取，后台刷新缓存条目
func (h *DnsHandler) prefetchAsync(upstreams []*UpstreamInstance, policy string,
	upstreamMgr *UpstreamManager, query *DnsQuery, key CacheKey) {

	if len(upstreams) == 0 || upstreamMgr == nil {
		h.module.cache.SetPrefetching(key, false)
		return
	}

	if h.module.metrics != nil {
		h.module.metrics.RecordPrefetch()
	}

	primary := upstreams[0]
	if dnsDebugEnabled {
		dnsLogf("[dns] prefetch: %s %s via %s (tag=%s, policy=%s)",
			dns.Type(uint16(query.QType)).String(), query.Name, primary.Addr, primary.ProxyTag, policy)
	}

	timeout := h.timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	prefetchCtx, cancel := context.WithTimeout(h.module.baseContext(), timeout)
	defer cancel()

	resp, _, _, _, err := h.exchangeUpstreams(prefetchCtx, upstreams, policy, query, upstreamMgr, nil)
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

	// cache.Set already clears Prefetching and resets PrefetchFailCount/Backoff on NOERROR.
	h.module.cache.Set(key, resp, resp.TTL)
	if resp.Rcode != dns.RcodeSuccess {
		h.module.cache.RecordPrefetchSuccess(key)
	}

	if dnsDebugEnabled {
		dnsLogf("[dns] prefetch completed: %s %s via %s",
			dns.Type(uint16(query.QType)).String(), query.Name, resp.Upstream)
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
	var ecsSubnet ECSSubnetKey
	if shouldSendUpstreamECS(upstream, query.ClientIP) {
		ecsSubnet = ecsSubnetKey(query.ClientIP)
	}
	return CacheKey{
		UpstreamAddr: upstreamAddr,
		ProxyTag:     proxyTag,
		Name:         asciiLower(query.Name),
		QType:        query.QType,
		ECSSubnet:    ecsSubnet,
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

	if isLocalhostDomain(query.Name) {
		resp := h.buildLocalhostResponse(query)
		if module.observingDNS() {
			module.emitQueryTrace(QueryTrace{
				Timestamp:  time.Now(),
				ClientAddr: queryClientAddr(query),
				Domain:     query.Name,
				QType:      QTypeToString(query.QType),
				RCode:      rcodeName(resp.Rcode),
				RuleID:     "localhost",
				Policy:     "local",
				Upstream:   "local",
				ProxyTag:   "direct",
				Answers:    extractAnswerSummary(resp.Answer),
			})
		}
		return resp, nil
	}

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
		return h.handleBypass(ctx, query, module, result, upstreamMgr)

	default: // "route"
		return h.handleRoute(ctx, query, module, result, upstreamMgr)
	}
}

// handleRoute sends the query to the matched upstream server(s).
func (h *DnsHandler) handleRoute(ctx context.Context, query *DnsQuery, module *DnsModule,
	result *RouteResult, upstreamMgr *UpstreamManager) (*DnsResponse, error) {

	var upstreamBuf [8]*UpstreamInstance
	var upstreams []*UpstreamInstance
	var policy string
	var cacheKey CacheKey
	usingBound := false
	if result.boundMgr == upstreamMgr && len(result.boundUpstreams) > 0 {
		upstreams = result.boundUpstreams
		policy = result.boundPolicy
		usingBound = true
		var ecsSubnet ECSSubnetKey
		if result.hasDirectBound && shouldAttachECS(query.ClientIP) {
			ecsSubnet = ecsSubnetKey(query.ClientIP)
		}
		cacheKey = CacheKey{
			UpstreamAddr: result.groupCacheAddr,
			ProxyTag:     result.groupProxyTag,
			Name:         asciiLower(query.Name),
			QType:        query.QType,
			ECSSubnet:    ecsSubnet,
		}
	} else {
		upstreams = resolveRouteUpstreams(result, module, upstreamMgr, &upstreamBuf)
		if len(upstreams) == 0 || upstreamMgr == nil {
			log.Printf("[dns] no upstream available for %s %s, returning stub", QTypeToString(query.QType), query.Name)
			return h.buildStubResponse(query), nil
		}
		policy = normalizeRoutePolicy(result.Policy, len(upstreams))
		cacheKey = buildGroupCacheKey(query, upstreams, policy)
	}

	primary := upstreams[0]
	upstreamID := result.UpstreamID
	if upstreamID == "" {
		upstreamID = primary.ID
	}

	if module.metrics != nil {
		module.metrics.RecordQuery(query, upstreamID)
		module.metrics.RecordAction("route")
		if result.RuleID != "" {
			module.metrics.RecordRuleHit(result.RuleID)
		}
	}

	proxyInfo := primary.ProxyTag
	if proxyInfo == "" {
		proxyInfo = "direct"
	}
	if dnsDebugEnabled {
		ruleInfo := ""
		if result.RuleID != "" {
			ruleInfo = fmt.Sprintf(" rule(%s)", result.RuleID)
		}
		dnsLogf("[dns] route: %s %s → %s(%s)%s action(route) policy(%s)",
			QTypeToString(query.QType), query.Name, upstreamID, proxyInfo, ruleInfo, policy)
	}

	cache := module.cache
	if cache != nil {
		if cached, ok, needPrefetch := cache.getForQueryWithPrefetch(cacheKey, query, !module.observingDNS()); ok {
			if dnsDebugEnabled {
				dnsLogf("[dns] cache-hit: %s %s", QTypeToString(query.QType), query.Name)
			}

			module.getStatCounters().cacheHits.Add(1)

			if module.metrics != nil {
				module.metrics.RecordCacheHit()
			}

			if needPrefetch {
				prefetchUpstreams := upstreams
				if !usingBound {
					prefetchUpstreams = append([]*UpstreamInstance(nil), upstreams...)
				}
				go h.prefetchAsync(prefetchUpstreams, policy, upstreamMgr, query, cacheKey)
			}

			if module.observingDNS() {
				upAddr := cached.Upstream
				if upAddr == "" {
					upAddr = primary.Addr
				}
				pTag := cached.ProxyTag
				if pTag == "" {
					pTag = proxyInfo
				}
				module.emitQueryTrace(QueryTrace{
					Timestamp:  time.Now(),
					ClientAddr: queryClientAddr(query),
					Domain:     query.Name,
					QType:      QTypeToString(query.QType),
					RCode:      rcodeName(cached.Rcode),
					RuleID:     result.RuleID,
					Policy:     policy,
					Upstream:   upAddr,
					ProxyTag:   pTag,
					Cached:     true,
					Answers:    extractAnswerSummary(cached.Answer),
				})
			}

			return cached, nil
		}

		if dnsDebugEnabled {
			dnsLogf("[dns] cache-miss: %s %s", QTypeToString(query.QType), query.Name)
		}

		module.getStatCounters().cacheMisses.Add(1)

		if module.metrics != nil {
			module.metrics.RecordCacheMiss()
		}
	}

	canCoalesce := !query.IsBootstrap
	var (
		resp       *DnsResponse
		rtt        time.Duration
		servedUpID string
		skipped    []string
		err        error
		shared     bool
	)

	if canCoalesce {
		flightTimeout := h.timeout
		if flightTimeout <= 0 {
			flightTimeout = 5 * time.Second
		}
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 && rem < flightTimeout {
				flightTimeout = rem
			}
		}
		val, sfErr, sfShared := h.inflight.Do(buildSingleflightKey(cacheKey), func() (interface{}, error) {
			flightCtx, cancelFlight := context.WithTimeout(module.baseContext(), flightTimeout)
			defer cancelFlight()
			r, elapsed, usedID, sk, exchErr := h.exchangeUpstreams(flightCtx, upstreams, policy, query, upstreamMgr, module.metrics)
			if exchErr != nil {
				return inflightOutcome{upstreamID: usedID, skipped: sk}, exchErr
			}
			if r != nil && cache != nil && !query.IsBootstrap {
				cache.Set(cacheKey, r, r.TTL)
			}
			return inflightOutcome{resp: r, rtt: elapsed, upstreamID: usedID, skipped: sk}, nil
		})
		err = sfErr
		shared = sfShared
		if val != nil {
			out := val.(inflightOutcome)
			resp = out.resp
			rtt = out.rtt
			servedUpID = out.upstreamID
			skipped = out.skipped
		}
	} else {
		exchCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			timeout := h.timeout
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			exchCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		resp, rtt, servedUpID, skipped, err = h.exchangeUpstreams(exchCtx, upstreams, policy, query, upstreamMgr, module.metrics)
		if err == nil && resp != nil && cache != nil && !query.IsBootstrap {
			cache.Set(cacheKey, resp, resp.TTL)
		}
	}

	if servedUpID == "" {
		servedUpID = upstreamID
	}

	servedProxyTag := proxyInfo
	servedUpAddr := primary.Addr
	if u, ok := upstreamMgr.GetUpstream(servedUpID); ok && u != nil {
		if u.Addr != "" {
			servedUpAddr = u.Addr
		}
		if u.ProxyTag != "" {
			servedProxyTag = u.ProxyTag
		} else {
			servedProxyTag = "direct"
		}
	}

	if err != nil {
		errTarget := primary.Addr
		if len(upstreams) > 1 {
			addrs := make([]string, len(upstreams))
			for i, u := range upstreams {
				addrs[i] = u.Addr
			}
			errTarget = strings.Join(addrs, ",")
		} else if servedUpAddr != "" {
			errTarget = servedUpAddr
		}
		log.Printf("[dns] error: %s %s: %v", errTarget, query.Name, err)

		module.stats.mu.Lock()
		module.stats.RoutedQueries[servedUpID]++
		module.stats.mu.Unlock()

		if module.metrics != nil {
			module.metrics.RecordError(servedUpID, err)
		}

		if module.observingDNS() {
			module.emitQueryTrace(QueryTrace{
				Timestamp:  time.Now(),
				ClientAddr: queryClientAddr(query),
				Domain:     query.Name,
				QType:      QTypeToString(query.QType),
				RuleID:     result.RuleID,
				Policy:     policy,
				Upstream:   errTarget,
				ProxyTag:   servedProxyTag,
				Skipped:    skipped,
				RTT:        rtt,
				Error:      err.Error(),
			})
		}

		return nil, fmt.Errorf("dns handler: upstream error: %w", err)
	}

	if resp == nil {
		log.Printf("[dns] empty response for %s %s", QTypeToString(query.QType), query.Name)
		return h.buildStubResponse(query), nil
	}

	if dnsDebugEnabled {
		dnsLogf("[dns] upstream: %s via %s (rtt=%dms)",
			resp.Upstream, proxyInfo, rtt.Milliseconds())
	}

	totalQ := module.statTotalQueries.Load()
	module.stats.mu.Lock()
	module.stats.RoutedQueries[servedUpID]++
	module.stats.AvgRTT = updateAvgRTT(module.stats.AvgRTT, rtt, totalQ)
	module.stats.mu.Unlock()

	if module.metrics != nil {
		module.metrics.RecordResponse(resp, rtt)
	}

	if module.observingDNS() {
		upAddr := resp.Upstream
		if upAddr == "" {
			upAddr = servedUpAddr
		}
		pTag := resp.ProxyTag
		if pTag == "" {
			pTag = servedProxyTag
		}
		module.emitQueryTrace(QueryTrace{
			Timestamp:  time.Now(),
			ClientAddr: queryClientAddr(query),
			Domain:     query.Name,
			QType:      QTypeToString(query.QType),
			RCode:      rcodeName(resp.Rcode),
			RuleID:     result.RuleID,
			Policy:     policy,
			Upstream:   upAddr,
			ProxyTag:   pTag,
			Skipped:    skipped,
			Answers:    extractAnswerSummary(resp.Answer),
			RTT:        rtt,
		})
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

	module.getStatCounters().rejectedQueries.Add(1)

	if module.metrics != nil {
		module.metrics.RecordQuery(query, "")
		module.metrics.RecordAction("reject")
		if result.RuleID != "" {
			module.metrics.RecordRuleHit(result.RuleID)
		}
	}

	if module.observingDNS() {
		module.emitQueryTrace(QueryTrace{
			Timestamp:  time.Now(),
			ClientAddr: queryClientAddr(query),
			Domain:     query.Name,
			QType:      QTypeToString(query.QType),
			RCode:      rcodeName(dns.RcodeRefused),
			RuleID:     result.RuleID,
			Policy:     "reject",
		})
	}

	return h.buildRefused(query), nil
}

// handleBypass handles bypass queries — sends directly without proxy routing.
func (h *DnsHandler) handleBypass(ctx context.Context, query *DnsQuery, module *DnsModule, result *RouteResult,
	upstreamMgr *UpstreamManager) (*DnsResponse, error) {

	if dnsDebugEnabled {
		dnsLogf("[dns] bypass: %s %s (rule=%s)", QTypeToString(query.QType), query.Name, result.RuleID)
	}

	module.getStatCounters().bypassedQueries.Add(1)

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

	bypassCtx := ctx
	if bypassCtx == nil {
		bypassCtx = context.Background()
	}
	if _, hasDeadline := bypassCtx.Deadline(); !hasDeadline {
		timeout := h.timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		var cancel context.CancelFunc
		bypassCtx, cancel = context.WithTimeout(bypassCtx, timeout)
		defer cancel()
	}

	start := time.Now()
	resp, err := upstreamMgr.ExchangeContext(bypassCtx, upstream, query, 2)
	rtt := time.Since(start)

	if err != nil {
		log.Printf("[dns] error: %s %s: %v", upstream.Addr, query.Name, err)
		if module.metrics != nil {
			module.metrics.RecordError(result.UpstreamID, err)
		}
		if module.observingDNS() {
			module.emitQueryTrace(QueryTrace{
				Timestamp:  time.Now(),
				ClientAddr: queryClientAddr(query),
				Domain:     query.Name,
				QType:      QTypeToString(query.QType),
				RuleID:     result.RuleID,
				Policy:     "bypass",
				Upstream:   upstream.Addr,
				ProxyTag:   "direct",
				RTT:        rtt,
				Error:      err.Error(),
			})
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
	if module.observingDNS() {
		module.emitQueryTrace(QueryTrace{
			Timestamp:  time.Now(),
			ClientAddr: queryClientAddr(query),
			Domain:     query.Name,
			QType:      QTypeToString(query.QType),
			RCode:      rcodeName(resp.Rcode),
			RuleID:     result.RuleID,
			Policy:     "bypass",
			Upstream:   upstream.Addr,
			ProxyTag:   "direct",
			Answers:    extractAnswerSummary(resp.Answer),
			RTT:        rtt,
		})
	}
	resp.ownedRawMsg = true
	return resp, nil
}

func queryClientAddr(q *DnsQuery) string {
	if q == nil || q.ClientIP == nil {
		return ""
	}
	return q.ClientIP.String()
}

func rcodeName(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok && s != "" {
		return s
	}
	return strconv.Itoa(rcode)
}

func extractAnswerSummary(rrs []dns.RR) []string {
	if len(rrs) == 0 {
		return nil
	}
	const maxAnswers = 4
	out := make([]string, 0, min(len(rrs), maxAnswers))
	for _, rr := range rrs {
		if len(out) >= maxAnswers {
			break
		}
		switch v := rr.(type) {
		case *dns.A:
			if v.A != nil {
				out = append(out, v.A.String())
			}
		case *dns.AAAA:
			if v.AAAA != nil {
				out = append(out, v.AAAA.String())
			}
		case *dns.CNAME:
			out = append(out, strings.TrimSuffix(v.Target, "."))
		case *dns.PTR:
			out = append(out, strings.TrimSuffix(v.Ptr, "."))
		case *dns.MX:
			out = append(out, strings.TrimSuffix(v.Mx, "."))
		case *dns.TXT:
			if len(v.Txt) > 0 {
				out = append(out, v.Txt[0])
			}
		}
	}
	return out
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

// isLocalhostDomain reports whether name is "localhost" or a subdomain of
// "localhost" (RFC 6761 section 6.3).
func isLocalhostDomain(name string) bool {
	norm := asciiLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	return norm == "localhost" || strings.HasSuffix(norm, ".localhost")
}

// buildLocalhostResponse answers localhost / *.localhost locally with loopback
// addresses (RFC 6761 section 6.3) so readiness probes and local lookups never
// depend on an external resolver or fail when nothing listens on 127.0.0.1:53.
func (h *DnsHandler) buildLocalhostResponse(query *DnsQuery) *DnsResponse {
	fqdn := dns.Fqdn(query.Name)
	m := new(dns.Msg)
	m.SetQuestion(fqdn, uint16(query.QType))
	m.Response = true
	m.RecursionAvailable = true
	m.Rcode = dns.RcodeSuccess

	const ttl uint32 = 3600
	switch query.QType {
	case TypeA:
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.IPv4(127, 0, 0, 1),
		}}
	case TypeAAAA:
		m.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.RR_Header{Name: fqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
			AAAA: net.IPv6loopback,
		}}
	}

	return &DnsResponse{
		Query:       *query,
		RawMsg:      m,
		Rcode:       dns.RcodeSuccess,
		Answer:      m.Answer,
		TTL:         ttl,
		Upstream:    "local",
		ProxyTag:    "direct",
		RTT:         0,
		Cached:      false,
		ownedRawMsg: true,
	}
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
