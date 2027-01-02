package dns

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
)

// RouteResult represents the result of routing a DNS query.
type RouteResult struct {
	// UpstreamID is the primary ID of the matched upstream server.
	UpstreamID string
	// UpstreamIDs is the ordered list of upstream IDs for this route (primary first).
	UpstreamIDs []string
	// UpstreamAddr is the address of the primary matched upstream server.
	UpstreamAddr string
	// Action is the routing action: route / reject / bypass.
	Action string
	// RuleID is the ID of the matched rule.
	RuleID string
	// Policy is the query policy: single / parallel / fallback.
	Policy string
	// ProxyTag is the proxy channel tag associated with the primary upstream.
	// Empty or "direct" means direct connection; other values indicate
	// a specific proxy outbound tag.
	ProxyTag string

	// Pre-bound upstream resolution snapshot populated by Router.BindUpstreams
	// so hot-path lookups avoid UpstreamManager.mu.RLock and group cache key formatting.
	boundMgr       *UpstreamManager
	boundUpstreams []*UpstreamInstance
	boundPolicy    string
	groupCacheAddr string
	groupProxyTag  string
	hasDirectBound bool
}

func formatGroupCacheAddr(upstreams []*UpstreamInstance, policy string) string {
	if len(upstreams) == 0 {
		return ""
	}
	if len(upstreams) == 1 {
		return upstreams[0].Addr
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
	return b.String()
}

func bindRouteResult(res *RouteResult, mgr *UpstreamManager) {
	res.boundMgr = nil
	res.boundUpstreams = nil
	res.boundPolicy = ""
	res.groupCacheAddr = ""
	res.groupProxyTag = ""
	res.hasDirectBound = false
	if mgr == nil {
		return
	}
	ids := res.UpstreamIDs
	if len(ids) == 0 && res.UpstreamID != "" {
		ids = []string{res.UpstreamID}
	}
	if len(ids) == 0 {
		return
	}
	resolved := make([]*UpstreamInstance, 0, len(ids))
	for _, id := range ids {
		u, ok := mgr.GetUpstream(id)
		if !ok || u == nil {
			continue
		}
		dup := false
		for _, existing := range resolved {
			if existing == u {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		resolved = append(resolved, u)
	}
	if len(resolved) == 0 {
		return
	}
	policy := normalizeRoutePolicy(res.Policy, len(resolved))
	proxyTag := "direct"
	if resolved[0].ProxyTag != "" {
		proxyTag = resolved[0].ProxyTag
	}
	hasDirect := false
	for _, u := range resolved {
		if isDirectProxyTag(u.ProxyTag) {
			hasDirect = true
			break
		}
	}
	res.boundMgr = mgr
	res.boundUpstreams = resolved
	res.boundPolicy = policy
	res.groupCacheAddr = formatGroupCacheAddr(resolved, policy)
	res.groupProxyTag = proxyTag
	res.hasDirectBound = hasDirect
}

func normalizeUpstreamIDs(primary string, list []string) []string {
	var raw []string
	if len(list) > 0 {
		raw = list
	} else if primary != "" {
		raw = []string{primary}
	}
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, id := range raw {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func normalizeRoutePolicy(policy string, upstreamCount int) string {
	if upstreamCount <= 1 {
		return "single"
	}
	if strings.EqualFold(strings.TrimSpace(policy), "parallel") {
		return "parallel"
	}
	return "fallback"
}

type routerSnapshot struct {
	matchers      [][]RuleMatcher
	ruleResults   []RouteResult
	defaultResult *RouteResult
}

// Router is the DNS query routing engine.
// It maintains an ordered list of rules and matches incoming queries
// against them to determine the upstream server(s).
type Router struct {
	rules                 []*DnsRule            // Ordered list of routing rules.
	matchers              [][]RuleMatcher       // Pre-built matchers for each rule.
	ruleResults           []RouteResult         // Pre-computed result per rule (read-only after UpdateRules).
	defaultResult         *RouteResult          // Pre-computed fallback result (read-only after UpdateRules).
	snapshot              atomic.Pointer[routerSnapshot]
	upstreamMap           map[string]string     // Upstream ID → upstream address mapping.
	upstreamProxyTag      map[string]string     // Upstream ID → proxy tag mapping.
	defaultUpstream       string                // Primary default upstream ID used when no rule matches.
	defaultUpstreams      []string              // Ordered default upstream IDs used when no rule matches.
	defaultPolicy         string                // Policy for defaultUpstreams: single / fallback / parallel.
	geositeResolver       GeositeResolver       // Resolves geosite tags (set externally).
	geositeStreamResolver GeositeStreamResolver // Optional streaming geosite resolver.
	externalMatcher       ExternalDomainMatcher // Optional shared geosite/ext matcher (e.g. xray DomainReg).
	boundMgr              *UpstreamManager      // Optional pre-bound upstream manager.
	mu                    sync.RWMutex
}

// NewRouter creates a new Router with the given rules and default upstream.
func NewRouter(rules []*DnsRule, upstreams []UpstreamConfig, defaultUpstream string) (*Router, error) {
	return NewRouterWithDefaults(rules, upstreams, normalizeUpstreamIDs(defaultUpstream, nil), "single", nil)
}

// NewRouterWithResolver creates a new Router with a GeositeResolver wired before
// initial rule compilation so geosite rules compile once before serving traffic.
func NewRouterWithResolver(rules []*DnsRule, upstreams []UpstreamConfig, defaultUpstream string, resolver GeositeResolver) (*Router, error) {
	return NewRouterWithDefaults(rules, upstreams, normalizeUpstreamIDs(defaultUpstream, nil), "single", resolver)
}

// NewRouterWithDefaults creates a new Router with ordered default upstreams and policy.
func NewRouterWithDefaults(rules []*DnsRule, upstreams []UpstreamConfig, defaultUpstreams []string, defaultPolicy string, resolver GeositeResolver) (*Router, error) {
	return NewRouterWithStreamDefaults(rules, upstreams, defaultUpstreams, defaultPolicy, resolver, nil)
}

// NewRouterWithStreamDefaults creates a new Router preferring streamResolver
// over slice-based GeositeResolver when compiling geosite rules.
func NewRouterWithStreamDefaults(rules []*DnsRule, upstreams []UpstreamConfig, defaultUpstreams []string, defaultPolicy string, resolver GeositeResolver, streamResolver GeositeStreamResolver) (*Router, error) {
	return NewRouterWithResolvers(rules, upstreams, defaultUpstreams, defaultPolicy, resolver, streamResolver, nil)
}

// NewRouterWithResolvers creates a new Router with full geosite/ext matcher hooks.
func NewRouterWithResolvers(rules []*DnsRule, upstreams []UpstreamConfig, defaultUpstreams []string, defaultPolicy string, resolver GeositeResolver, streamResolver GeositeStreamResolver, externalMatcher ExternalDomainMatcher) (*Router, error) {
	normDefaults := normalizeUpstreamIDs("", defaultUpstreams)
	primaryDefault := ""
	if len(normDefaults) > 0 {
		primaryDefault = normDefaults[0]
	}
	r := &Router{
		rules:                 make([]*DnsRule, 0),
		matchers:              make([][]RuleMatcher, 0),
		upstreamMap:           make(map[string]string),
		upstreamProxyTag:      make(map[string]string),
		defaultUpstream:       primaryDefault,
		defaultUpstreams:      normDefaults,
		defaultPolicy:         normalizeRoutePolicy(defaultPolicy, len(normDefaults)),
		geositeResolver:       resolver,
		geositeStreamResolver: streamResolver,
		externalMatcher:       externalMatcher,
	}

	// Build upstream address and proxy tag mapping.
	for _, u := range upstreams {
		if u.ID != "" {
			r.upstreamMap[u.ID] = u.Addr
			if u.ProxyTag != "" {
				r.upstreamProxyTag[u.ID] = u.ProxyTag
			}
		}
	}

	// Load and compile rules.
	if err := r.UpdateRules(rules); err != nil {
		return nil, fmt.Errorf("new router: %w", err)
	}

	return r, nil
}

// BindUpstreams pre-resolves every route's UpstreamInstance slice and group
// cache key against mgr, replacing results atomically so concurrent readers
// never race.
func (r *Router) BindUpstreams(mgr *UpstreamManager) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.boundMgr = mgr
	newResults := make([]RouteResult, len(r.ruleResults))
	copy(newResults, r.ruleResults)
	for i := range newResults {
		bindRouteResult(&newResults[i], mgr)
	}
	var newDefault *RouteResult
	if r.defaultResult != nil {
		cp := *r.defaultResult
		bindRouteResult(&cp, mgr)
		newDefault = &cp
	}
	r.ruleResults = newResults
	r.defaultResult = newDefault
	r.snapshot.Store(&routerSnapshot{
		matchers:      r.matchers,
		ruleResults:   newResults,
		defaultResult: newDefault,
	})
}

// Route matches a DNS query against the rule list and returns the routing result.
// Rules are evaluated in order; the first matching rule determines the result.
// If no rule matches, the default upstream(s) are used.
func (r *Router) Route(query *DnsQuery) *RouteResult {
	var (
		matchersList [][]RuleMatcher
		resultsList  []RouteResult
		defaultRes   *RouteResult
	)
	if snap := r.snapshot.Load(); snap != nil {
		matchersList = snap.matchers
		resultsList = snap.ruleResults
		defaultRes = snap.defaultResult
	} else {
		r.mu.RLock()
		matchersList = r.matchers
		resultsList = r.ruleResults
		defaultRes = r.defaultResult
		r.mu.RUnlock()
	}

	for i, matchers := range matchersList {
		if MatchAll(matchers, query) {
			res := &resultsList[i]
			if dnsDebugEnabled {
				dnsLogf("[dns router] rule %q matched query %s %s → upstream=%s action=%s policy=%s",
					res.RuleID, query.Name, res.UpstreamID, res.UpstreamAddr, res.Action, res.Policy)
			}
			return res
		}
	}

	if defaultRes == nil {
		defaultRes = &RouteResult{Action: "route", Policy: "single"}
	}
	if dnsDebugEnabled {
		dnsLogf("[dns router] no rule matched for %s %d → using default upstream %s (policy=%s)",
			query.Name, query.QType, defaultRes.UpstreamID, defaultRes.Policy)
	}
	return defaultRes
}

// UpdateRules replaces the current rule set with new rules.
// It rebuilds all matchers for the new rules, expanding geosite tags using
// the configured resolver.
func (r *Router) UpdateRules(rules []*DnsRule) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	newRules := make([]*DnsRule, len(rules))
	newMatchers := make([][]RuleMatcher, len(rules))
	newResults := make([]RouteResult, len(rules))

	for i, rule := range rules {
		// Validate and build matchers, passing the configured geosite/ext resolvers.
		matchers, err := BuildMatchersWithResolvers(rule, r.geositeResolver, r.geositeStreamResolver, r.externalMatcher)
		if err != nil {
			return fmt.Errorf("rule %d (id=%q): %w", i, rule.ID, err)
		}

		// Copy the rule.
		cp := *rule
		ids := normalizeUpstreamIDs(rule.Upstream, rule.Upstreams)
		primaryID := ""
		if len(ids) > 0 {
			primaryID = ids[0]
		}
		cp.Upstream = primaryID
		cp.Upstreams = ids
		newRules[i] = &cp
		newMatchers[i] = matchers

		action := rule.Action
		if action == "" {
			action = "route"
		}
		policy := normalizeRoutePolicy(rule.Policy, len(ids))
		newResults[i] = RouteResult{
			UpstreamID:   primaryID,
			UpstreamIDs:  ids,
			UpstreamAddr: r.upstreamMap[primaryID],
			Action:       action,
			RuleID:       rule.ID,
			Policy:       policy,
			ProxyTag:     r.upstreamProxyTag[primaryID],
		}
		if r.boundMgr != nil {
			bindRouteResult(&newResults[i], r.boundMgr)
		}
	}

	defaultIDs := normalizeUpstreamIDs(r.defaultUpstream, r.defaultUpstreams)
	primaryDefault := ""
	if len(defaultIDs) > 0 {
		primaryDefault = defaultIDs[0]
	}

	defaultRes := &RouteResult{
		UpstreamID:   primaryDefault,
		UpstreamIDs:  defaultIDs,
		UpstreamAddr: r.upstreamMap[primaryDefault],
		Action:       "route",
		RuleID:       "",
		Policy:       normalizeRoutePolicy(r.defaultPolicy, len(defaultIDs)),
		ProxyTag:     r.upstreamProxyTag[primaryDefault],
	}
	if r.boundMgr != nil {
		bindRouteResult(defaultRes, r.boundMgr)
	}

	r.rules = newRules
	r.matchers = newMatchers
	r.ruleResults = newResults
	r.defaultResult = defaultRes
	r.snapshot.Store(&routerSnapshot{
		matchers:      newMatchers,
		ruleResults:   newResults,
		defaultResult: defaultRes,
	})

	log.Printf("[dns router] updated rules: %d rules loaded", len(rules))
	return nil
}

// ListRules returns a copy of all registered rules.
func (r *Router) ListRules() []*DnsRule {
	r.mu.RLock()
	defer r.mu.RUnlock()

	rules := make([]*DnsRule, len(r.rules))
	for i, rule := range r.rules {
		cp := *rule
		if len(rule.Upstreams) > 0 {
			cp.Upstreams = append([]string(nil), rule.Upstreams...)
		}
		rules[i] = &cp
	}
	return rules
}

// SetGeositeResolver sets the geosite tag resolver function.
func (r *Router) SetGeositeResolver(resolver GeositeResolver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.geositeResolver = resolver
}

// SetGeositeStreamResolver sets the streaming geosite tag resolver function.
func (r *Router) SetGeositeStreamResolver(resolver GeositeStreamResolver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.geositeStreamResolver = resolver
}

// SetExternalDomainMatcher sets the shared geosite/ext matcher hook.
func (r *Router) SetExternalDomainMatcher(matcher ExternalDomainMatcher) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.externalMatcher = matcher
}

// Reload reloads the router configuration from a DnsModuleConfig.
func (r *Router) Reload(cfg *DnsModuleConfig) error {
	if cfg == nil {
		return fmt.Errorf("router reload: config is nil")
	}

	// Convert RuleConfigs to DnsRules.
	rules := make([]*DnsRule, len(cfg.Rules))
	for i, rc := range cfg.Rules {
		rules[i] = &DnsRule{
			ID:            rc.ID,
			Domain:        rc.Domain,
			DomainSuffix:  rc.DomainSuffix,
			DomainKeyword: rc.DomainKeyword,
			DomainRegex:   rc.DomainRegex,
			IP:            rc.IP,
			QueryType:     rc.QueryType,
			ClientIP:      rc.ClientIP,
			Upstream:      rc.Upstream,
			Upstreams:     rc.Upstreams,
			Action:        rc.Action,
			Policy:        rc.Policy,
		}
	}

	defaultIDs, defaultPolicy := selectDefaultUpstreams(cfg)
	primaryDefault := ""
	if len(defaultIDs) > 0 {
		primaryDefault = defaultIDs[0]
	}

	// Rebuild upstream mapping.
	r.mu.Lock()
	r.upstreamMap = make(map[string]string)
	r.upstreamProxyTag = make(map[string]string)
	for _, u := range cfg.Upstreams {
		if u.ID != "" {
			r.upstreamMap[u.ID] = u.Addr
			if u.ProxyTag != "" {
				r.upstreamProxyTag[u.ID] = u.ProxyTag
			}
		}
	}
	r.defaultUpstream = primaryDefault
	r.defaultUpstreams = defaultIDs
	r.defaultPolicy = defaultPolicy
	r.mu.Unlock()

	return r.UpdateRules(rules)
}
