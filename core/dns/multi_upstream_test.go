package dns

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type mockDoHBehavior struct {
	mu       sync.Mutex
	answerIP string
	rcode    int
	httpErr  int
	delay    time.Duration
	hits     atomic.Int32
	canceled atomic.Int32
}

func (b *mockDoHBehavior) set(answerIP string, rcode int, httpErr int, delay time.Duration) {
	b.mu.Lock()
	b.answerIP = answerIP
	b.rcode = rcode
	b.httpErr = httpErr
	b.delay = delay
	b.mu.Unlock()
}

func startMockDoHServer(t *testing.T, behavior *mockDoHBehavior) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		behavior.hits.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		behavior.mu.Lock()
		answerIP := behavior.answerIP
		rcode := behavior.rcode
		httpErr := behavior.httpErr
		delay := behavior.delay
		behavior.mu.Unlock()

		if delay > 0 {
			select {
			case <-r.Context().Done():
				behavior.canceled.Add(1)
				return
			case <-time.After(delay):
			}
		}
		if httpErr != 0 {
			http.Error(w, "upstream error", httpErr)
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Rcode = rcode
		if rcode == dns.RcodeSuccess && answerIP != "" && len(req.Question) > 0 {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    120,
				},
				A: net.ParseIP(answerIP),
			})
		}
		packed, err := resp.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func withDoHRoots(t *testing.T, servers ...*httptest.Server) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, s := range servers {
		pool.AddCert(s.Certificate())
	}
	prev := dohRootCAs
	dohRootCAs = pool
	t.Cleanup(func() { dohRootCAs = prev })
}

func firstAnswerIP(t *testing.T, resp *DnsResponse) string {
	t.Helper()
	if resp == nil || len(resp.Answer) == 0 {
		return ""
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected A record, got %T", resp.Answer[0])
	}
	return a.A.String()
}

func TestMultiDoHOrderedFallbackAndReordering(t *testing.T) {
	primary := &mockDoHBehavior{answerIP: "1.1.1.1", rcode: dns.RcodeSuccess}
	backup := &mockDoHBehavior{answerIP: "2.2.2.2", rcode: dns.RcodeSuccess}
	srvA := startMockDoHServer(t, primary)
	srvB := startMockDoHServer(t, backup)
	withDoHRoots(t, srvA, srvB)

	buildHandler := func(order []string) *DnsHandler {
		cfg := DefaultDnsModuleConfig()
		cfg.Cache.Enabled = false
		cfg.Upstreams = []UpstreamConfig{
			{ID: "u-a", Addr: srvA.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
			{ID: "u-b", Addr: srvB.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
		}
		cfg.Rules = []RuleConfig{
			{ID: "r1", DomainSuffix: []string{"example.com"}, Upstream: order[0], Upstreams: order, Policy: "fallback"},
		}
		mod := NewDnsModule(cfg)
		mod.upstreamMgr = NewUpstreamManager(cfg.Upstreams)
		t.Cleanup(mod.upstreamMgr.Close)
		router, err := NewRouterWithDefaults([]*DnsRule{{
			ID:           "r1",
			DomainSuffix: []string{"example.com"},
			Upstream:     order[0],
			Upstreams:    order,
			Policy:       "fallback",
		}}, cfg.Upstreams, order, "fallback", nil)
		if err != nil {
			t.Fatalf("NewRouterWithDefaults: %v", err)
		}
		mod.router = router
		return NewDnsHandler(5*time.Second, mod)
	}

	// Order [u-a, u-b]: u-a is primary; backup is untouched when primary succeeds.
	h1 := buildHandler([]string{"u-a", "u-b"})
	resp, err := h1.HandleQuery(context.Background(), &DnsQuery{Name: "a.example.com", QType: TypeA})
	if err != nil {
		t.Fatalf("HandleQuery failed: %v", err)
	}
	if got := firstAnswerIP(t, resp); got != "1.1.1.1" {
		t.Fatalf("got IP %q, want 1.1.1.1", got)
	}
	if primary.hits.Load() != 1 || backup.hits.Load() != 0 {
		t.Fatalf("expected primary=1 backup=0, got primary=%d backup=%d", primary.hits.Load(), backup.hits.Load())
	}

	// Primary returns NXDOMAIN: authoritative answer must NOT failover to backup.
	primary.set("", dns.RcodeNameError, 0, 0)
	resp, err = h1.HandleQuery(context.Background(), &DnsQuery{Name: "missing.example.com", QType: TypeA})
	if err != nil {
		t.Fatalf("NXDOMAIN query failed: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("got rcode %d, want NXDOMAIN", resp.Rcode)
	}
	if backup.hits.Load() != 0 {
		t.Fatalf("NXDOMAIN must not trigger backup failover, got backup hits=%d", backup.hits.Load())
	}

	// Primary returns SERVFAIL: must automatically fail over to backup u-b.
	primary.set("", dns.RcodeServerFailure, 0, 0)
	resp, err = h1.HandleQuery(context.Background(), &DnsQuery{Name: "sf.example.com", QType: TypeA})
	if err != nil {
		t.Fatalf("SERVFAIL failover query failed: %v", err)
	}
	if got := firstAnswerIP(t, resp); got != "2.2.2.2" {
		t.Fatalf("got IP %q, want backup 2.2.2.2", got)
	}
	if backup.hits.Load() != 1 {
		t.Fatalf("expected backup hits=1, got %d", backup.hits.Load())
	}

	// Reversed order [u-b, u-a]: u-b becomes primary cleanly.
	primary.set("1.1.1.1", dns.RcodeSuccess, 0, 0)
	primary.hits.Store(0)
	backup.hits.Store(0)
	h2 := buildHandler([]string{"u-b", "u-a"})
	resp, err = h2.HandleQuery(context.Background(), &DnsQuery{Name: "reordered.example.com", QType: TypeA})
	if err != nil {
		t.Fatalf("reordered query failed: %v", err)
	}
	if got := firstAnswerIP(t, resp); got != "2.2.2.2" {
		t.Fatalf("reordered order got IP %q, want 2.2.2.2", got)
	}
	if backup.hits.Load() != 1 || primary.hits.Load() != 0 {
		t.Fatalf("reordered expected u-b=1 u-a=0, got u-b=%d u-a=%d", backup.hits.Load(), primary.hits.Load())
	}
}

func TestMultiDoHFallbackCooldownAndRecovery(t *testing.T) {
	prevThreshold := upstreamCooldownThreshold
	prevDuration := upstreamCooldownDuration
	upstreamCooldownThreshold = 2
	upstreamCooldownDuration = 120 * time.Millisecond
	t.Cleanup(func() {
		upstreamCooldownThreshold = prevThreshold
		upstreamCooldownDuration = prevDuration
	})

	primary := &mockDoHBehavior{httpErr: http.StatusBadGateway}
	backup := &mockDoHBehavior{answerIP: "2.2.2.2", rcode: dns.RcodeSuccess}
	srvA := startMockDoHServer(t, primary)
	srvB := startMockDoHServer(t, backup)
	withDoHRoots(t, srvA, srvB)

	cfg := DefaultDnsModuleConfig()
	cfg.Cache.Enabled = false
	cfg.Upstreams = []UpstreamConfig{
		{ID: "u-a", Addr: srvA.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
		{ID: "u-b", Addr: srvB.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
	}
	cfg.DefaultUpstreams = []string{"u-a", "u-b"}
	cfg.DefaultPolicy = "fallback"

	mod := NewDnsModule(cfg)
	mod.upstreamMgr = NewUpstreamManager(cfg.Upstreams)
	t.Cleanup(mod.upstreamMgr.Close)
	router, err := NewRouterWithDefaults(nil, cfg.Upstreams, cfg.DefaultUpstreams, cfg.DefaultPolicy, nil)
	if err != nil {
		t.Fatalf("NewRouterWithDefaults: %v", err)
	}
	mod.router = router
	h := NewDnsHandler(5*time.Second, mod)

	// Two consecutive failures put primary into cooldown while backup serves both.
	for i := 0; i < 2; i++ {
		resp, err := h.HandleQuery(context.Background(), &DnsQuery{Name: "fail.example.org", QType: TypeA})
		if err != nil || firstAnswerIP(t, resp) != "2.2.2.2" {
			t.Fatalf("query %d expected backup 2.2.2.2, got resp=%v err=%v", i, resp, err)
		}
	}
	if primary.hits.Load() != 2 {
		t.Fatalf("expected 2 primary hits before cooldown, got %d", primary.hits.Load())
	}

	// During cooldown, queries must go straight to backup without touching primary.
	resp, err := h.HandleQuery(context.Background(), &DnsQuery{Name: "cooled.example.org", QType: TypeA})
	if err != nil || firstAnswerIP(t, resp) != "2.2.2.2" {
		t.Fatalf("during cooldown expected backup 2.2.2.2, got resp=%v err=%v", resp, err)
	}
	if primary.hits.Load() != 2 {
		t.Fatalf("primary should be skipped during cooldown, got hits=%d", primary.hits.Load())
	}

	// Bring primary back online, wait for cooldown expiry, confirm automatic recovery to primary.
	primary.set("1.1.1.1", dns.RcodeSuccess, 0, 0)
	time.Sleep(150 * time.Millisecond)

	resp, err = h.HandleQuery(context.Background(), &DnsQuery{Name: "recovered.example.org", QType: TypeA})
	if err != nil || firstAnswerIP(t, resp) != "1.1.1.1" {
		t.Fatalf("after cooldown expected primary recovery 1.1.1.1, got resp=%v err=%v", resp, err)
	}
	if primary.hits.Load() != 3 {
		t.Fatalf("expected primary to be probed after cooldown, got hits=%d", primary.hits.Load())
	}
}

func TestMultiDoHParallelRacesSkipsServfailAndCancelsSlower(t *testing.T) {
	fastServfail := &mockDoHBehavior{rcode: dns.RcodeServerFailure}
	fastValid := &mockDoHBehavior{answerIP: "9.9.9.9", rcode: dns.RcodeSuccess, delay: 25 * time.Millisecond}
	slowValid := &mockDoHBehavior{answerIP: "8.8.8.8", rcode: dns.RcodeSuccess, delay: 2 * time.Second}

	srvSF := startMockDoHServer(t, fastServfail)
	srvFast := startMockDoHServer(t, fastValid)
	srvSlow := startMockDoHServer(t, slowValid)
	withDoHRoots(t, srvSF, srvFast, srvSlow)

	cfg := DefaultDnsModuleConfig()
	cfg.Cache.Enabled = true
	cfg.Upstreams = []UpstreamConfig{
		{ID: "u-sf", Addr: srvSF.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
		{ID: "u-slow", Addr: srvSlow.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
		{ID: "u-fast", Addr: srvFast.URL + "/dns-query", Protocol: "https", ProxyTag: "direct"},
	}
	cfg.DefaultUpstreams = []string{"u-sf", "u-slow", "u-fast"}
	cfg.DefaultPolicy = "parallel"

	mod := NewDnsModule(cfg)
	mod.upstreamMgr = NewUpstreamManager(cfg.Upstreams)
	mod.cache = NewDnsCache(&cfg.Cache)
	t.Cleanup(mod.upstreamMgr.Close)
	router, err := NewRouterWithDefaults(nil, cfg.Upstreams, cfg.DefaultUpstreams, cfg.DefaultPolicy, nil)
	if err != nil {
		t.Fatalf("NewRouterWithDefaults: %v", err)
	}
	mod.router = router
	h := NewDnsHandler(5*time.Second, mod)

	start := time.Now()
	resp, err := h.HandleQuery(context.Background(), &DnsQuery{Name: "race.example.net", QType: TypeA})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("parallel query failed: %v", err)
	}
	if got := firstAnswerIP(t, resp); got != "9.9.9.9" {
		t.Fatalf("parallel got IP %q, want fastest valid 9.9.9.9", got)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("parallel query took %v, expected < 500ms without waiting for 2s slow upstream", elapsed)
	}

	// Wait briefly for server handler to observe cancellation on slow request.
	deadline := time.Now().Add(500 * time.Millisecond)
	for slowValid.canceled.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if slowValid.canceled.Load() == 0 {
		t.Fatalf("expected slower in-flight DoH request to be cancelled once faster valid response won")
	}

	// Subsequent identical query must hit the shared group cache (0 extra upstream hits).
	hitsBefore := fastValid.hits.Load()
	resp2, err := h.HandleQuery(context.Background(), &DnsQuery{Name: "RACE.example.net", QType: TypeA})
	if err != nil || firstAnswerIP(t, resp2) != "9.9.9.9" {
		t.Fatalf("cached query failed: resp=%v err=%v", resp2, err)
	}
	if fastValid.hits.Load() != hitsBefore {
		t.Fatalf("expected group cache hit with 0 upstream calls, got +%d", fastValid.hits.Load()-hitsBefore)
	}
}
