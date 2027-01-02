package dns

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// QueryTrace carries a single completed DNS lookup for optional observers
// such as the bounded request inspector.
type QueryTrace struct {
	Timestamp  time.Time
	ClientAddr string
	Domain     string
	QType      string
	RCode      string
	RuleID     string
	Policy     string
	Upstream   string
	ProxyTag   string
	Cached     bool
	Skipped    []string
	Answers    []string
	RTT        time.Duration
	Error      string
}

// QueryObserver receives completed DNS query traces when active.
type QueryObserver interface {
	ShouldObserveDNS() bool
	RecordDNS(QueryTrace)
}

type queryObserverBox struct {
	obs QueryObserver
}

type moduleStatCounters struct {
	rejectedQueries sync.Counter[int64]
	bypassedQueries sync.Counter[int64]
	cacheHits       sync.Counter[int64]
	cacheMisses     sync.Counter[int64]
}

type moduleComponents struct {
	router      *Router
	upstreamMgr *UpstreamManager
}

// DnsModule is the top-level lifecycle manager for the DNS module.
// It coordinates the listener, router, upstream manager, cache, and statistics.
type DnsModule struct {
	config                *DnsModuleConfig
	listener              *DnsListener
	handler               *DnsHandler
	router                *Router
	upstreamMgr           *UpstreamManager
	components            atomic.Pointer[moduleComponents]
	cache                 *DnsCache // DNS 缓存模块（LRU + TTL 双淘汰）
	stats                 DnsStats
	statTotalQueries      atomic.Int64 // read on every upstream response for AvgRTT weight
	statCounters          atomic.Pointer[moduleStatCounters]
	metrics               *DnsMetrics     // 指标收集器（新增）
	diagnostics           *Diagnostics    // 诊断模块（新增）
	dispatcher            RouteDispatcher // xray-core 内部路由调度器（Start 前设置）
	geositeResolver       GeositeResolver       // geosite 标签解析器（Start 前设置，避免重复编译规则）
	geositeStreamResolver GeositeStreamResolver // 流式 geosite 标签解析器（避免中间切片与 protobuf 对象分配）
	externalDomainMatcher ExternalDomainMatcher // 共享 geosite/ext 匹配器（如 xray DomainReg）
	queryObserver         atomic.Pointer[queryObserverBox]
	mu                    sync.RWMutex
	ctx                   context.Context
	cancel                context.CancelFunc
	wg                    sync.WaitGroup
	healthy               bool
}

func (m *DnsModule) getStatCounters() *moduleStatCounters {
	if c := m.statCounters.Load(); c != nil {
		return c
	}
	fresh := &moduleStatCounters{}
	if m.statCounters.CompareAndSwap(nil, fresh) {
		return fresh
	}
	return m.statCounters.Load()
}

// NewDnsModule creates a new DnsModule with the given configuration.
func NewDnsModule(config *DnsModuleConfig) *DnsModule {
	if config == nil {
		config = DefaultDnsModuleConfig()
	}
	// Bind the egress interface before any dialer exists: every socket the
	// module opens, including one a caller creates before Start, must leave
	// through the physical interface once a TUN holds the default route.
	SetEgressInterface(config.EgressInterface)
	m := &DnsModule{
		config: config,
		stats: DnsStats{
			RoutedQueries: make(map[string]int64),
			StartedAt:     time.Now(),
		},
		metrics:     NewDnsMetrics(),
		diagnostics: nil, // 在 Start 中创建，因为需要引用 module 自身
	}
	m.statCounters.Store(&moduleStatCounters{})
	return m
}

func upstreamHostname(u UpstreamConfig) string {
	if u.Protocol == "https" {
		if parsed, err := url.Parse(u.Addr); err == nil {
			return parsed.Hostname()
		}
		return ""
	}
	if host, _, err := net.SplitHostPort(u.Addr); err == nil {
		return host
	}
	return strings.TrimSpace(u.Addr)
}

func (m *DnsModule) collectDirectBootstrapDomains() []string {
	directHosts := make(map[string]bool)
	proxiedHosts := make(map[string]bool)
	var directOrder []string

	for _, u := range m.config.Upstreams {
		if u.Bootstrap {
			continue
		}
		host := upstreamHostname(u)
		norm := normalizeBootstrapHost(host)
		if norm == "" || norm == "localhost" || net.ParseIP(host) != nil {
			continue
		}
		if isDirectProxyTag(u.ProxyTag) {
			if !directHosts[norm] {
				directHosts[norm] = true
				directOrder = append(directOrder, host)
			}
		} else {
			proxiedHosts[norm] = true
		}
	}

	var domains []string
	seen := make(map[string]bool)
	for _, d := range m.config.Bootstrap {
		d = strings.TrimSpace(d)
		norm := normalizeBootstrapHost(d)
		if norm == "" || norm == "localhost" || net.ParseIP(d) != nil {
			continue
		}
		// Never locally bootstrap hostnames that belong solely to proxied
		// upstreams: they are resolved remotely by the proxy outbound.
		if proxiedHosts[norm] && !directHosts[norm] {
			log.Printf("[dns module] bootstrap: skipping proxied-only domain %s", d)
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			domains = append(domains, d)
		}
	}
	for _, host := range directOrder {
		norm := normalizeBootstrapHost(host)
		if !seen[norm] {
			seen[norm] = true
			domains = append(domains, host)
		}
	}
	return domains
}

// Start initializes and starts all DNS module components.
// It validates the configuration, creates the handler, router, upstream manager,
// and listener, and begins serving DNS queries on the configured address.
func (m *DnsModule) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.healthy {
		return fmt.Errorf("dns module: already started")
	}

	if err := m.config.Validate(); err != nil {
		return fmt.Errorf("dns module: invalid config: %w", err)
	}

	m.ctx, m.cancel = context.WithCancel(context.Background())

	// Initialize diagnostics (requires module reference).
	m.diagnostics = NewDiagnostics(m)

	// Initialize statistics.
	m.statTotalQueries.Store(0)
	m.statCounters.Store(&moduleStatCounters{})
	m.stats = DnsStats{
		RoutedQueries: make(map[string]int64),
		StartedAt:     time.Now(),
	}

	// Reset metrics (fresh start).
	m.metrics.Reset()

	// Normalize default ports and TLS ServerName before bootstrap so both
	// direct and proxied upstreams keep their canonical address/SNI.
	for i, upstream := range m.config.Upstreams {
		if upstream.Protocol != "https" {
			if _, _, err := net.SplitHostPort(upstream.Addr); err != nil {
				port := "53"
				switch upstream.Protocol {
				case "tcp-tls", "tls":
					port = "853"
				}
				m.config.Upstreams[i].Addr = net.JoinHostPort(upstream.Addr, port)
				log.Printf("[dns module] added default port %s to upstream %s (protocol=%s)", port, upstream.Addr, upstream.Protocol)
			}
		}
		if !upstream.Bootstrap && m.config.Upstreams[i].ServerName == "" &&
			(upstream.Protocol == "https" || upstream.Protocol == "tcp-tls" || upstream.Protocol == "tls") {
			if host := upstreamHostname(m.config.Upstreams[i]); host != "" && net.ParseIP(host) == nil {
				m.config.Upstreams[i].ServerName = host
			}
		}
	}

	// Pre-resolve direct upstream domains within a bounded startup budget.
	// Proxied upstream domains are excluded and resolved remotely by the proxy;
	// direct domains that fail at boot retry lazily on demand via marked sockets.
	bootstrapDomains := m.collectDirectBootstrapDomains()
	resolvedBootstrap := map[string]bootstrapEntry{}
	if len(bootstrapDomains) > 0 {
		log.Printf("[dns module] bootstrap: %d direct domains to resolve: %v", len(bootstrapDomains), bootstrapDomains)
		bootCtx, bootCancel := context.WithTimeout(m.ctx, 4*time.Second)
		resolvedBootstrap = m.resolveBootstrapEntries(bootCtx, bootstrapDomains)
		bootCancel()
		log.Printf("[dns module] bootstrap: resolved %d/%d direct domains", len(resolvedBootstrap), len(bootstrapDomains))
		for domain, entry := range resolvedBootstrap {
			log.Printf("[dns module] bootstrap: %s → %s", domain, entry.ip)
		}
	} else {
		log.Printf("[dns module] bootstrap: no direct domains to resolve")
	}

	// 打印最终上游列表
	log.Printf("[dns module] upstream list after bootstrap:")
	for _, u := range m.config.Upstreams {
		log.Printf("[dns module]   id=%s addr=%s protocol=%s proxy_tag=%s", u.ID, u.Addr, u.Protocol, u.ProxyTag)
	}

	// Create the UpstreamManager.
	m.upstreamMgr = NewUpstreamManager(m.config.Upstreams)
	m.upstreamMgr.setBootstrapEntries(resolvedBootstrap)
	moduleCtx := m.ctx
	m.upstreamMgr.SetBootstrapResolver(func(ctx context.Context, host string) (string, time.Duration, error) {
		if moduleCtx != nil {
			select {
			case <-moduleCtx.Done():
				return "", 0, moduleCtx.Err()
			default:
			}
			derived, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(moduleCtx, cancel)
			defer stop()
			defer cancel()
			ctx = derived
		}
		return m.resolveBootstrapDomain(ctx, host)
	})

	// Set xray-core internal dispatcher (if configured before Start).
	if m.dispatcher != nil {
		m.upstreamMgr.SetDispatcher(m.dispatcher)
	}

	// Set proxy address resolver from ProxyMap (if configured).
	if len(m.config.ProxyMap) > 0 {
		proxyMap := m.config.ProxyMap
		m.upstreamMgr.SetProxyAddrResolver(func(proxyTag string) string {
			if addr, ok := proxyMap[proxyTag]; ok {
				return addr
			}
			return ""
		})
	}

	// Initialize cache if enabled.
	if m.config.Cache.Enabled {
		m.cache = NewDnsCache(&m.config.Cache)
		log.Printf("[dns module] cache initialized: size=%d, minTTL=%d, maxTTL=%d, prefetch=%v",
			m.config.Cache.Size, m.config.Cache.MinTTL, m.config.Cache.MaxTTL, m.config.Cache.Prefetch)
	} else {
		m.cache = nil
		log.Printf("[dns module] cache disabled")
	}

	// Build rules from config.
	rules := make([]*DnsRule, len(m.config.Rules))
	for i, rc := range m.config.Rules {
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

	defaultUpstreams, defaultPolicy := selectDefaultUpstreams(m.config)

	// Create the Router and pre-bind upstream instances for lock-free hot-path lookup.
	router, err := NewRouterWithResolvers(rules, m.config.Upstreams, defaultUpstreams, defaultPolicy, m.geositeResolver, m.geositeStreamResolver, m.externalDomainMatcher)
	if err != nil {
		m.cancel()
		return fmt.Errorf("dns module: failed to create router: %w", err)
	}
	router.BindUpstreams(m.upstreamMgr)
	m.router = router
	m.components.Store(&moduleComponents{
		router:      m.router,
		upstreamMgr: m.upstreamMgr,
	})

	// Create the DNS handler with the configured timeout.
	timeout := time.Duration(m.config.Listener.Timeout) * time.Second
	m.handler = NewDnsHandler(timeout, m)

	// Create the DNS listener.
	m.listener = NewDnsListener(&m.config.Listener, m.handler)

	// Start the listener.
	log.Printf("[dns module] starting DNS listener on %s", m.config.Listener.ListenAddr)
	if err := m.listener.Start(); err != nil {
		m.components.Store(nil)
		m.cancel()
		return fmt.Errorf("dns module: failed to start listener: %w", err)
	}

	m.healthy = true
	log.Printf("[dns module] started successfully: %s", m.config.String())
	return nil
}

func selectDefaultUpstream(config *DnsModuleConfig) string {
	ids, _ := selectDefaultUpstreams(config)
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}

func selectDefaultUpstreams(config *DnsModuleConfig) ([]string, string) {
	if config == nil {
		return nil, "single"
	}
	if ids := normalizeUpstreamIDs(config.DefaultUpstream, config.DefaultUpstreams); len(ids) > 0 {
		return ids, normalizeRoutePolicy(config.DefaultPolicy, len(ids))
	}
	defaultUpstream := ""
	for _, u := range config.Upstreams {
		if !u.Bootstrap {
			defaultUpstream = u.ID
			if defaultUpstream == "" {
				defaultUpstream = u.Addr
			}
			// Continue iterating — the LAST non-bootstrap upstream wins.
		}
	}
	if defaultUpstream == "" && len(config.Upstreams) > 0 {
		u := config.Upstreams[len(config.Upstreams)-1]
		defaultUpstream = u.ID
		if defaultUpstream == "" {
			defaultUpstream = u.Addr
		}
	}
	if defaultUpstream == "" {
		return nil, "single"
	}
	return []string{defaultUpstream}, "single"
}

const bootstrapHedgeDelay = 250 * time.Millisecond

// resolveBootstrapEntries resolves a list of direct upstream domains concurrently
// within ctx, returning TTL-bounded bootstrap entries.
func (m *DnsModule) resolveBootstrapEntries(ctx context.Context, domains []string) map[string]bootstrapEntry {
	resolved := make(map[string]bootstrapEntry, len(domains))
	if len(domains) == 0 {
		return resolved
	}

	sysServers := m.collectBootstrapDns()
	if len(sysServers) == 0 {
		log.Printf("[dns module] warning: no DNS servers available for bootstrap resolution")
		return resolved
	}

	log.Printf("[dns module] resolving %d bootstrap domains using %d DNS servers", len(domains), len(sysServers))
	for _, s := range sysServers {
		log.Printf("[dns module]   bootstrap DNS: %s", s.String())
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for _, rawDomain := range domains {
		domain := strings.TrimSpace(rawDomain)
		if domain == "" {
			continue
		}
		key := normalizeBootstrapHost(domain)
		if net.ParseIP(domain) != nil {
			mu.Lock()
			resolved[key] = bootstrapEntry{ip: domain}
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(domain, key string) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			ip, ttl, err := m.resolveBootstrapDomainWithServers(ctx, domain, sysServers)
			if err != nil {
				return
			}
			now := time.Now()
			mu.Lock()
			resolved[key] = bootstrapEntry{
				ip:         ip,
				resolvedAt: now,
				expiresAt:  now.Add(clampBootstrapTTL(ttl)),
			}
			mu.Unlock()
		}(domain, key)
	}
	wg.Wait()
	if ctx.Err() != nil && len(resolved) < len(domains) {
		log.Printf("[dns module] bootstrap startup budget reached, remaining domains will resolve lazily on demand")
	}

	return resolved
}

// resolveBootstrapDomain resolves a single direct upstream domain via the
// module's marked/bound bootstrap DNS servers without touching the OS resolver.
func (m *DnsModule) resolveBootstrapDomain(ctx context.Context, domain string) (string, time.Duration, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return "", 0, fmt.Errorf("empty bootstrap domain")
	}
	if net.ParseIP(domain) != nil {
		return domain, 0, nil
	}
	sysServers := m.collectBootstrapDns()
	if len(sysServers) == 0 {
		return "", 0, fmt.Errorf("no DNS servers available for bootstrap resolution")
	}
	return m.resolveBootstrapDomainWithServers(ctx, domain, sysServers)
}

func (m *DnsModule) resolveBootstrapDomainWithServers(ctx context.Context, domain string, sysServers []netip.AddrPort) (string, time.Duration, error) {
	if len(sysServers) == 0 {
		return "", 0, fmt.Errorf("no DNS servers available for bootstrap resolution")
	}
	if len(sysServers) == 1 {
		addr := sysServers[0].String()
		ip, ttl, err := queryBootstrapServer(ctx, addr, domain)
		if err != nil {
			log.Printf("[dns module] warning: bootstrap resolution failed for %s (all bootstrap DNS exhausted): %v", domain, err)
			return "", 0, err
		}
		log.Printf("[dns module] bootstrap resolved %s → %s via %s (ttl=%v)", domain, ip, addr, ttl)
		return ip, ttl, nil
	}

	type attemptResult struct {
		ip   string
		ttl  time.Duration
		addr string
		err  error
	}
	hedgeCtx, cancelHedge := context.WithCancel(ctx)
	defer cancelHedge()

	results := make(chan attemptResult, len(sysServers))
	launched := 0
	finished := 0
	var lastErr error

	launch := func(srv netip.AddrPort) {
		addr := srv.String()
		launched++
		go func() {
			ip, ttl, err := queryBootstrapServer(hedgeCtx, addr, domain)
			results <- attemptResult{ip: ip, ttl: ttl, addr: addr, err: err}
		}()
	}

	// Start server 0 immediately; if it hasn't replied within bootstrapHedgeDelay
	// (or fails fast), launch the next server so an unreachable first nameserver
	// never stalls core startup/reload for 1.5-4s.
	launch(sysServers[0])
	timer := time.NewTimer(bootstrapHedgeDelay)
	defer timer.Stop()

	for finished < len(sysServers) {
		if launched < len(sysServers) {
			select {
			case res := <-results:
				finished++
				if res.err == nil {
					log.Printf("[dns module] bootstrap resolved %s → %s via %s (ttl=%v)", domain, res.ip, res.addr, res.ttl)
					return res.ip, res.ttl, nil
				}
				lastErr = res.err
				log.Printf("[dns module] bootstrap: %s via %s failed: %v", domain, res.addr, res.err)
				if finished == launched && launched < len(sysServers) {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					launch(sysServers[launched])
					timer.Reset(bootstrapHedgeDelay)
				}
			case <-timer.C:
				launch(sysServers[launched])
				if launched < len(sysServers) {
					timer.Reset(bootstrapHedgeDelay)
				}
			case <-ctx.Done():
				return "", 0, ctx.Err()
			}
		} else {
			select {
			case res := <-results:
				finished++
				if res.err == nil {
					log.Printf("[dns module] bootstrap resolved %s → %s via %s (ttl=%v)", domain, res.ip, res.addr, res.ttl)
					return res.ip, res.ttl, nil
				}
				lastErr = res.err
				log.Printf("[dns module] bootstrap: %s via %s failed: %v", domain, res.addr, res.err)
			case <-ctx.Done():
				return "", 0, ctx.Err()
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no A/AAAA answer found")
	}
	log.Printf("[dns module] warning: bootstrap resolution failed for %s (all bootstrap DNS exhausted): %v", domain, lastErr)
	return "", 0, lastErr
}

func queryBootstrapServer(ctx context.Context, serverAddr, domain string) (string, time.Duration, error) {
	// Use SO_MARK=0x80 (or bound egress interface on macOS/Windows) to bypass
	// transparent-proxy DNS redirect rules, and carry our loop token so a local
	// resolver forwarding back to v2rayA is immediately refused instead of looping.
	query := func(qtype uint16) (string, time.Duration, error) {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(domain), qtype)
		msg.RecursionDesired = true
		markOutgoing(msg)

		qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()

		client := newMarkedDnsClient("udp")
		client.Timeout = 1500 * time.Millisecond
		client.Dialer.Timeout = 1500 * time.Millisecond
		resp, _, err := client.ExchangeContext(qCtx, msg, serverAddr)
		if err != nil {
			return "", 0, err
		}
		if resp == nil {
			return "", 0, fmt.Errorf("empty response")
		}
		if resp.Rcode != dns.RcodeSuccess {
			return "", 0, fmt.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
		}
		for _, ans := range resp.Answer {
			switch rr := ans.(type) {
			case *dns.A:
				if qtype == dns.TypeA && rr.A != nil && !rr.A.IsUnspecified() {
					return rr.A.String(), time.Duration(rr.Hdr.Ttl) * time.Second, nil
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA && rr.AAAA != nil && !rr.AAAA.IsUnspecified() {
					return rr.AAAA.String(), time.Duration(rr.Hdr.Ttl) * time.Second, nil
				}
			}
		}
		return "", 0, nil
	}

	ip, ttl, err := query(dns.TypeA)
	if err != nil {
		return "", 0, err
	}
	if ip != "" {
		return ip, ttl, nil
	}
	// Fall back to AAAA for IPv6-only direct DoH/DoT hosts.
	ip, ttl, err = query(dns.TypeAAAA)
	if err != nil {
		return "", 0, err
	}
	if ip != "" {
		return ip, ttl, nil
	}
	return "", 0, fmt.Errorf("no A/AAAA record")
}

// wellKnownPublicDns 是硬编码的著名公共 DNS 服务器列表，作为 bootstrap 解析的兜底。
// 当系统 DNS 不可用（被劫持/不可达）时，使用这些知名服务器来解析上游域名。
// 同时包含 IPv4 和 IPv6 地址，确保在各种网络环境下都能工作。
var wellKnownPublicDns = []string{
	// 阿里 DNS
	"223.5.5.5:53",
	"223.6.6.6:53",
	"[2400:3200::1]:53",
	"[2400:3200:baba::1]:53",
	// 腾讯 DNS
	"119.29.29.29:53",
	// Google DNS
	"8.8.8.8:53",
	"8.8.4.4:53",
	"[2001:4860:4860::8888]:53",
	"[2001:4860:4860::8844]:53",
	// Cloudflare DNS
	"1.1.1.1:53",
	"1.0.0.1:53",
	"[2606:4700:4700::1111]:53",
	"[2606:4700:4700::1001]:53",
}

// getSystemDNS is overridden in tests to prevent host resolvers from polluting
// offline bootstrap isolation checks.
var getSystemDNS = GetSystemDNS

// collectBootstrapDns 收集可用的 bootstrap DNS 服务器地址。
// 优先级：
//  1. 配置中保存的系统 DNS（劫持发生前由 v2rayA 读取并写入配置）
//  2. /etc/resolv.conf 实时读取
//  3. 硬编码的著名公共 DNS（兜底，确保即使系统 DNS 不可用也能解析）
func (m *DnsModule) collectBootstrapDns() []netip.AddrPort {
	var servers []netip.AddrPort
	seen := make(map[string]bool) // 去重

	addAddrPort := func(ap netip.AddrPort, source string) {
		if m.isOwnAddress(ap) {
			log.Printf("[dns module] bootstrap: skipping own address %s from %s", ap.String(), source)
			return
		}
		canon := ap.String()
		if !seen[canon] {
			servers = append(servers, ap)
			seen[canon] = true
		}
	}

	addServers := func(list []string, source string) {
		for _, s := range list {
			if ap, err := netip.ParseAddrPort(s); err == nil {
				addAddrPort(ap, source)
			}
		}
	}

	// 1. 配置中保存的系统 DNS（劫持发生前由 v2rayA 读取并写入配置）
	if len(m.config.BootstrapDns) > 0 {
		addServers(m.config.BootstrapDns, "config")
	}

	// 2. /etc/resolv.conf 实时读取（劫持可能已生效，但过滤掉自身的地址避免自引用）
	for _, ap := range getSystemDNS() {
		addAddrPort(ap, "system DNS")
	}

	// 3. 硬编码的著名公共 DNS（兜底）
	// 即使系统 DNS 全部被劫持，也能通过公共 DNS 解析上游域名
	addServers(wellKnownPublicDns, "public fallback")

	return servers
}

// isOwnAddress 检查地址是否是 DNS 模块自身监听的地址。
// 用于过滤 bootstrap 中的自引用地址，避免循环。
func (m *DnsModule) isOwnAddress(ap netip.AddrPort) bool {
	if m != nil && m.config != nil {
		if matchesListenerAddr(ap, m.config.Listener.ListenAddr) {
			return true
		}
		for _, extra := range m.config.Listener.ExtraListenAddrs {
			if matchesListenerAddr(ap, extra) {
				return true
			}
		}
	}
	return isOwnAddress(ap)
}

func matchesListenerAddr(ap netip.AddrPort, listener string) bool {
	if listener == "" {
		return false
	}
	lp, err := netip.ParseAddrPort(listener)
	if err != nil {
		return false
	}
	if lp == ap {
		return true
	}
	return lp.Addr().IsUnspecified() && lp.Port() == ap.Port() && ap.Addr().IsLoopback()
}

func isOwnAddress(ap netip.AddrPort) bool {
	if !ap.Addr().IsLoopback() && !ap.Addr().IsPrivate() {
		return false
	}
	// 检查是否是常见的 DNS 模块自身地址
	selfAddrs := []string{
		"127.0.0.1:53",
		"127.2.0.17:53",
		"127.0.0.1:5353",
		"127.0.0.1:52353",
		"[::1]:52353",
	}
	for _, addr := range selfAddrs {
		if parsed, err := netip.ParseAddrPort(addr); err == nil {
			if parsed == ap {
				return true
			}
		}
	}
	return false
}

// Stop gracefully shuts down the DNS module and all its components.
// It stops the listener and waits for all goroutines to complete.
func (m *DnsModule) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	SetEgressInterface("")

	if !m.healthy {
		return nil // Already stopped.
	}

	log.Printf("[dns module] stopping...")

	// Stop the listener.
	if m.listener != nil {
		if err := m.listener.Stop(); err != nil {
			log.Printf("[dns module] listener stop error: %v", err)
		}
	}

	if m.cancel != nil {
		m.cancel()
	}
	if m.upstreamMgr != nil {
		m.upstreamMgr.Close()
	}
	m.components.Store(nil)

	m.wg.Wait()
	m.healthy = false
	log.Printf("[dns module] stopped")
	return nil
}

// Healthy returns true if the DNS module is running and healthy.
func (m *DnsModule) Healthy() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.healthy {
		return false
	}
	if m.listener == nil {
		return false
	}
	return m.listener.Healthy()
}

// Stats returns a map of current module statistics.
// This now includes rich metrics from the DnsMetrics collector.
func (m *DnsModule) Stats() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Collect DnsStats (backward compatibility).
	counters := m.getStatCounters()
	totalQueries := m.statTotalQueries.Load()
	rejected := counters.rejectedQueries.Value()
	bypassed := counters.bypassedQueries.Value()
	cacheHits := counters.cacheHits.Value()
	cacheMisses := counters.cacheMisses.Value()

	m.stats.mu.Lock()
	avgRTT := m.stats.AvgRTT

	// Copy routed queries map.
	routedQueries := make(map[string]int64, len(m.stats.RoutedQueries))
	for k, v := range m.stats.RoutedQueries {
		routedQueries[k] = v
	}
	m.stats.mu.Unlock()

	// Collect cache stats if available.
	var cacheSize int
	var cacheHitRate float64
	var cacheEvictions int64
	var cachePrefetchCnt int64
	if m.cache != nil {
		cs := m.cache.Stats()
		cacheSize = cs.Size
		cacheHitRate = cs.HitRate
		cacheEvictions = cs.Evictions
		cachePrefetchCnt = cs.PrefetchCnt
	}

	// Build stats map (basic stats for backward compatibility).
	stats := map[string]interface{}{
		"healthy":          m.healthy,
		"listener":         m.config.Listener.String(),
		"total_queries":    totalQueries,
		"rejected_queries": rejected,
		"bypassed_queries": bypassed,
		"cache_hits":       cacheHits,
		"cache_misses":     cacheMisses,
		"cache_size":       cacheSize,
		"cache_hit_rate":   cacheHitRate,
		"cache_evictions":  cacheEvictions,
		"cache_prefetchs":  cachePrefetchCnt,
		"avg_rtt":          avgRTT.String(),
		"routed_queries":   routedQueries,
		"num_rules":        len(m.config.Rules),
		"num_upstreams":    len(m.config.Upstreams),
	}

	// Add rich metrics from DnsMetrics if available.
	if m.metrics != nil {
		snap := m.metrics.Snapshot()
		stats["metrics_total_queries"] = snap.TotalQueries
		stats["metrics_total_responses"] = snap.TotalResponses
		stats["metrics_total_errors"] = snap.TotalErrors
		stats["metrics_total_timeouts"] = snap.TotalTimeouts
		stats["metrics_cache_hits"] = snap.CacheHits
		stats["metrics_cache_misses"] = snap.CacheMisses
		stats["metrics_cache_evictions"] = snap.CacheEvictions
		stats["metrics_prefetch_count"] = snap.PrefetchCount
		stats["metrics_routed"] = snap.RoutedQueries
		stats["metrics_rejected"] = snap.RejectedQueries
		stats["metrics_bypassed"] = snap.BypassedQueries
		stats["metrics_uptime"] = snap.Uptime

		// Query type breakdown.
		if len(snap.QueriesByType) > 0 {
			stats["queries_by_type"] = snap.QueriesByType
		}

		// Rule hits.
		if len(snap.HitsByRule) > 0 {
			stats["rule_hits"] = snap.HitsByRule
		}

		// Latency buckets.
		if len(snap.LatencyBuckets) > 0 {
			latencyMap := make(map[string]int64)
			for _, lb := range snap.LatencyBuckets {
				latencyMap[lb.Label] = lb.Count
			}
			stats["latency_distribution"] = latencyMap
		}

		// Upstream stats.
		if len(snap.QueriesByUpstream) > 0 {
			upstreamStats := make(map[string]map[string]interface{})
			for upstream, um := range snap.QueriesByUpstream {
				upstreamStats[upstream] = map[string]interface{}{
					"queries":   um.Queries,
					"successes": um.Successes,
					"errors":    um.Errors,
					"avg_rtt":   um.AvgRTT.String(),
					"min_rtt":   um.MinRTT.String(),
					"max_rtt":   um.MaxRTT.String(),
				}
			}
			stats["upstream_stats"] = upstreamStats
		}
	}

	return stats
}

// SetDispatcher sets the xray-core routing dispatcher for internal routing.
// Must be called before Start().
func (m *DnsModule) SetDispatcher(d RouteDispatcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dispatcher = d
}

// SetGeositeResolver sets the geosite tag resolver used when compiling rules.
// Calling this before Start() avoids compiling rules twice or serving early
// queries without geosite expansion.
func (m *DnsModule) SetGeositeResolver(r GeositeResolver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.geositeResolver = r
}

// SetGeositeStreamResolver sets the streaming geosite resolver used when
// compiling rules so large tags populate compactDomainSet directly.
func (m *DnsModule) SetGeositeStreamResolver(r GeositeStreamResolver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.geositeStreamResolver = r
}

// SetExternalDomainMatcher sets the shared geosite/ext matcher hook (e.g. xray
// geodata.DomainReg) used when compiling DNS routing rules.
func (m *DnsModule) SetExternalDomainMatcher(r ExternalDomainMatcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.externalDomainMatcher = r
}

func (m *DnsModule) getComponents() (*Router, *UpstreamManager) {
	if c := m.components.Load(); c != nil {
		return c.router, c.upstreamMgr
	}
	m.mu.RLock()
	r, u := m.router, m.upstreamMgr
	m.mu.RUnlock()
	return r, u
}

func (m *DnsModule) baseContext() context.Context {
	if m != nil && m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

// Config returns the module configuration.
func (m *DnsModule) Config() *DnsModuleConfig {
	return m.config
}

// GetRouter returns the router instance.
func (m *DnsModule) GetRouter() *Router {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.router
}

// GetUpstreamManager returns the upstream manager instance.
func (m *DnsModule) GetUpstreamManager() *UpstreamManager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.upstreamMgr
}

// GetCache returns the DNS cache instance.
func (m *DnsModule) GetCache() *DnsCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cache
}

// GetMetrics returns the metrics collector.
func (m *DnsModule) GetMetrics() *DnsMetrics {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.metrics
}

// GetDiagnostics returns the diagnostics collector.
func (m *DnsModule) GetDiagnostics() *Diagnostics {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.diagnostics
}

// SetQueryObserver registers or clears an optional DNS query observer.
// Safe to call concurrently at any point in the module lifecycle.
func (m *DnsModule) SetQueryObserver(obs QueryObserver) {
	if obs == nil {
		m.queryObserver.Store(nil)
		return
	}
	m.queryObserver.Store(&queryObserverBox{obs: obs})
}

func (m *DnsModule) observingDNS() bool {
	if m == nil {
		return false
	}
	box := m.queryObserver.Load()
	return box != nil && box.obs != nil && box.obs.ShouldObserveDNS()
}

func (m *DnsModule) emitQueryTrace(tr QueryTrace) {
	if m == nil {
		return
	}
	box := m.queryObserver.Load()
	if box != nil && box.obs != nil && box.obs.ShouldObserveDNS() {
		box.obs.RecordDNS(tr)
	}
}
