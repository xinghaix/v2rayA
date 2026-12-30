package dns

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type noopBenchResponseWriter struct {
	remote net.Addr
}

func (w *noopBenchResponseWriter) LocalAddr() net.Addr         { return w.remote }
func (w *noopBenchResponseWriter) RemoteAddr() net.Addr        { return w.remote }
func (w *noopBenchResponseWriter) WriteMsg(msg *dns.Msg) error { return nil }
func (w *noopBenchResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *noopBenchResponseWriter) Close() error                { return nil }
func (w *noopBenchResponseWriter) TsigStatus() error           { return nil }
func (w *noopBenchResponseWriter) TsigTimersOnly(bool)         {}
func (w *noopBenchResponseWriter) Hijack()                     {}

func buildLargeBenchRouter(b *testing.B) *Router {
	b.Helper()
	cnSuffixes := make([]string, 40000)
	for i := range cnSuffixes {
		cnSuffixes[i] = fmt.Sprintf("cn-site-%d.cn", i)
	}
	cnSuffixes[len(cnSuffixes)-1] = "bilibili.com"
	cnExact := make([]string, 5000)
	for i := range cnExact {
		cnExact[i] = fmt.Sprintf("exact-%d.qq.com", i)
	}

	nonCnSuffixes := make([]string, 35000)
	for i := range nonCnSuffixes {
		nonCnSuffixes[i] = fmt.Sprintf("foreign-site-%d.org", i)
	}
	nonCnSuffixes[len(nonCnSuffixes)-1] = "github.com"

	resolver := func(tag string) (domains, suffixes []string) {
		switch tag {
		case "cn":
			return cnExact, cnSuffixes
		case "geolocation-!cn":
			return nil, nonCnSuffixes
		default:
			return nil, nil
		}
	}

	rules := []*DnsRule{
		{ID: "rule-node", Domain: []string{"node1.relay.example.net", "node2.relay.example.net"}, Upstream: "direct-dns", Action: "route"},
		{ID: "rule-cn", Domain: []string{"geosite:cn"}, Upstream: "direct-dns", Action: "route"},
		{ID: "rule-foreign", Domain: []string{"geosite:geolocation-!cn"}, Upstream: "proxy-dns", Action: "route"},
	}

	r := &Router{
		upstreamMap:      map[string]string{"direct-dns": "223.5.5.5:53", "proxy-dns": "8.8.8.8:53"},
		upstreamProxyTag: map[string]string{"direct-dns": "direct", "proxy-dns": "proxy"},
		defaultUpstream:  "direct-dns",
		geositeResolver:  resolver,
	}
	if err := r.UpdateRules(rules); err != nil {
		b.Fatal(err)
	}
	return r
}

func BenchmarkRouterGeositeHitCNTail(b *testing.B) {
	r := buildLargeBenchRouter(b)
	q := &DnsQuery{Name: "api.live.bilibili.com.", QType: TypeA}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := r.Route(q)
		if res.UpstreamID != "direct-dns" {
			b.Fatalf("unexpected upstream %s", res.UpstreamID)
		}
	}
}

func BenchmarkRouterGeositeMissDefault(b *testing.B) {
	r := buildLargeBenchRouter(b)
	q := &DnsQuery{Name: "unknown.unlisted-domain.xyz.", QType: TypeA}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := r.Route(q)
		if res.UpstreamID != "direct-dns" {
			b.Fatalf("unexpected upstream %s", res.UpstreamID)
		}
	}
}

func BenchmarkDnsListenerCachedParallel(b *testing.B) {
	cfg := DefaultDnsModuleConfig()
	cfg.Upstreams = []UpstreamConfig{
		{ID: "direct-dns", Addr: "127.0.0.1:53535", Protocol: "udp", ProxyTag: "direct"},
	}
	cfg.DefaultUpstream = "direct-dns"
	cfg.Rules = []RuleConfig{
		{ID: "r1", DomainSuffix: []string{"example.com"}, Upstream: "direct-dns", Action: "route"},
	}
	mod := NewDnsModule(cfg)
	mod.cache = NewDnsCache(&cfg.Cache)
	mod.metrics = NewDnsMetrics()
	mod.upstreamMgr = NewUpstreamManager(cfg.Upstreams)
	router, err := NewRouter([]*DnsRule{
		{ID: "r1", DomainSuffix: []string{"example.com"}, Upstream: "direct-dns", Action: "route"},
	}, cfg.Upstreams, cfg.DefaultUpstream)
	if err != nil {
		b.Fatal(err)
	}
	router.BindUpstreams(mod.upstreamMgr)
	mod.router = router
	handler := NewDnsHandler(5*time.Second, mod)

	key := CacheKey{
		UpstreamAddr: "127.0.0.1:53535",
		ProxyTag:     "direct",
		Name:         "www.example.com.",
		QType:        TypeA,
	}
	mod.cache.Set(key, newTestDNSResponse("www.example.com.", TypeA, dns.RcodeSuccess, 300), 300)

	listener := NewDnsListener(&cfg.Listener, handler)
	listener.ctx, listener.cancel = context.WithCancel(context.Background())
	defer listener.cancel()

	writer := &noopBenchResponseWriter{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := new(dns.Msg)
		req.SetQuestion("www.example.com.", dns.TypeA)
		for pb.Next() {
			listener.handlePacket(writer, req)
		}
	})
}

type delayedTCPBenchDispatcher struct {
	dials atomic.Int64
	addr  string
}

func (d *delayedTCPBenchDispatcher) Dispatch(ctx context.Context, network, addr, proxyTag string) (net.Conn, error) {
	d.dials.Add(1)
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", d.addr)
}

func BenchmarkDispatchedTCPSequential(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := &dns.Server{
		Listener: ln,
		Net:      "tcp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			rr, _ := dns.NewRR(r.Question[0].Name + " 300 IN A 93.184.216.34")
			m.Answer = append(m.Answer, rr)
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	disp := &delayedTCPBenchDispatcher{addr: ln.Addr().String()}
	mgr := NewUpstreamManager([]UpstreamConfig{
		{ID: "proxy-tcp", Addr: "8.8.8.8:53", Protocol: "tcp", ProxyTag: "proxy"},
	})
	mgr.SetDispatcher(disp)
	up, _ := mgr.GetUpstream("proxy-tcp")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q := &DnsQuery{Name: fmt.Sprintf("h%d.example.com.", i), QType: TypeA}
		resp, err := mgr.Exchange(up, q)
		if err != nil || resp == nil {
			b.Fatalf("exchange failed: %v", err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(disp.dials.Load())/float64(b.N), "dials/op")
}

func TestDomainGroupMatcherSemanticsAndOrdering(t *testing.T) {
	resolver := func(tag string) (domains, suffixes []string) {
		if tag == "test" {
			return []string{"exact.example.org", "regexp:^api-[0-9]+\\.service\\.io$"}, []string{"bilibili.com", ".subonly.net"}
		}
		return nil, nil
	}
	rules := []*DnsRule{
		{ID: "node-direct", Domain: []string{"node1.bilibili.com"}, Upstream: "direct-dns", Action: "route"},
		{ID: "geosite-proxy", Domain: []string{"geosite:test"}, Upstream: "proxy-dns", Action: "route"},
	}
	upstreams := []UpstreamConfig{
		{ID: "direct-dns", Addr: "223.5.5.5:53", Protocol: "udp", ProxyTag: "direct"},
		{ID: "proxy-dns", Addr: "8.8.8.8:53", Protocol: "tcp", ProxyTag: "proxy"},
	}
	r, err := NewRouterWithResolver(rules, upstreams, "direct-dns", resolver)
	if err != nil {
		t.Fatal(err)
	}

	// First-match-wins ordering: node1.bilibili.com must hit node-direct despite geosite:test suffix bilibili.com.
	if got := r.Route(&DnsQuery{Name: "Node1.BiliBili.COM.", QType: TypeA}); got.RuleID != "node-direct" {
		t.Fatalf("expected node-direct first match, got %q", got.RuleID)
	}
	// Suffix match covers root and subdomains, case-insensitively.
	for _, q := range []string{"bilibili.com.", "API.LIVE.BILIBILI.COM.", "exact.example.org.", "api-42.service.io."} {
		if got := r.Route(&DnsQuery{Name: q, QType: TypeA}); got.RuleID != "geosite-proxy" {
			t.Fatalf("query %q: expected geosite-proxy, got %q", q, got.RuleID)
		}
	}
	// Leading-dot .subonly.net matches subdomains only, not subonly.net itself.
	if got := r.Route(&DnsQuery{Name: "a.subonly.net.", QType: TypeA}); got.RuleID != "geosite-proxy" {
		t.Fatalf("expected a.subonly.net to match .subonly.net, got %q", got.RuleID)
	}
	if got := r.Route(&DnsQuery{Name: "subonly.net.", QType: TypeA}); got.RuleID != "" {
		t.Fatalf("expected subonly.net root not to match .subonly.net, got %q", got.RuleID)
	}
}

func TestDnsHandlerSingleflightAndMixedCaseCache(t *testing.T) {
	var upstreamCalls atomic.Int64
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Net:        "udp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			upstreamCalls.Add(1)
			time.Sleep(25 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			rr, _ := dns.NewRR(r.Question[0].Name + " 300 IN A 203.0.113.10")
			m.Answer = []dns.RR{rr}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	cfg := DefaultDnsModuleConfig()
	cfg.Upstreams = []UpstreamConfig{
		{ID: "u1", Addr: pc.LocalAddr().String(), Protocol: "udp", ProxyTag: "direct"},
	}
	cfg.DefaultUpstream = "u1"
	mod := NewDnsModule(cfg)
	mod.cache = NewDnsCache(&cfg.Cache)
	mod.metrics = NewDnsMetrics()
	mod.upstreamMgr = NewUpstreamManager(cfg.Upstreams)
	defer mod.upstreamMgr.Close()
	mod.router, err = NewRouter(nil, cfg.Upstreams, "u1")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewDnsHandler(5*time.Second, mod)

	const callers = 12
	errs := make(chan error, callers)
	msgs := make(chan *dns.Msg, callers)
	for i := 0; i < callers; i++ {
		qName := "coalesce.example.com."
		if i%2 == 1 {
			qName = "CoAlEsCe.ExAmPlE.cOm."
		}
		go func(name string) {
			resp, err := handler.HandleQuery(context.Background(), &DnsQuery{Name: name, QType: TypeA})
			if err != nil {
				errs <- err
				return
			}
			msgs <- resp.RawMsg
			errs <- nil
		}(qName)
	}

	var first *dns.Msg
	for i := 0; i < callers; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("HandleQuery error: %v", err)
		}
		m := <-msgs
		if first == nil {
			first = m
		} else if m == first {
			t.Fatal("concurrent singleflight callers must not share the same *dns.Msg pointer")
		}
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream call, got %d", got)
	}

	// Follow-up mixed-case query must hit the populated cache with 0 new upstream calls.
	cached, err := handler.HandleQuery(context.Background(), &DnsQuery{Name: "COALESCE.EXAMPLE.COM.", QType: TypeA})
	if err != nil || !cached.Cached {
		t.Fatalf("expected mixed-case cache hit, err=%v cached=%v", err, cached != nil && cached.Cached)
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("expected still 1 upstream call after cache hit, got %d", got)
	}
}

func TestDispatchedTCPConnectionPoolAndStaleRecovery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var dropAfterFirst atomic.Bool
	dropAfterFirst.Store(true)

	srv := &dns.Server{
		Listener: ln,
		Net:      "tcp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			rr, _ := dns.NewRR(r.Question[0].Name + " 300 IN A 198.51.100.7")
			m.Answer = []dns.RR{rr}
			_ = w.WriteMsg(m)
			if dropAfterFirst.CompareAndSwap(true, false) {
				_ = w.Close()
			}
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	disp := &delayedTCPBenchDispatcher{addr: ln.Addr().String()}
	mgr := NewUpstreamManager([]UpstreamConfig{
		{ID: "proxy-tcp", Addr: "8.8.8.8:53", Protocol: "tcp", ProxyTag: "proxy"},
	})
	defer mgr.Close()
	mgr.SetDispatcher(disp)
	up, _ := mgr.GetUpstream("proxy-tcp")

	// Query 1: dials connection #1 (server closes it right after replying).
	if _, err := mgr.Exchange(up, &DnsQuery{Name: "q1.example.com.", QType: TypeA}); err != nil {
		t.Fatalf("q1 failed: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	// Query 2: encounters closed pooled connection #1, transparently redials connection #2.
	if _, err := mgr.Exchange(up, &DnsQuery{Name: "q2.example.com.", QType: TypeA}); err != nil {
		t.Fatalf("q2 stale recovery failed: %v", err)
	}
	// Queries 3..6: reuse connection #2 with 0 additional dials.
	for i := 3; i <= 6; i++ {
		if _, err := mgr.Exchange(up, &DnsQuery{Name: fmt.Sprintf("q%d.example.com.", i), QType: TypeA}); err != nil {
			t.Fatalf("q%d failed: %v", i, err)
		}
	}
	if got := disp.dials.Load(); got != 2 {
		t.Fatalf("expected 2 total dials (1 initial + 1 stale redial, then reuse), got %d", got)
	}
}
