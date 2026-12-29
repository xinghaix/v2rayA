package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func TestIsPublicAddr(t *testing.T) {
	publicAddrs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"45.76.211.88",
		"223.104.68.142",
		"2409:8a1e:6c32:1080::4f2a",
		"2606:4700:4700::1111",
		"::ffff:45.76.211.88", // IPv4-mapped IPv6 unmaps to public IPv4
	}
	for _, raw := range publicAddrs {
		if !IsPublicAddr(netip.MustParseAddr(raw)) {
			t.Errorf("IsPublicAddr(%q) = false, want true", raw)
		}
	}

	nonPublicAddrs := []string{
		"0.0.0.0",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"192.0.2.1",
		"192.168.1.5",
		"198.18.0.1",
		"198.51.100.2",
		"203.0.113.9",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"ff02::1",
		"2001:db8::1",
		"64:ff9b::1.1.1.1",
		"100::1",
	}
	for _, raw := range nonPublicAddrs {
		if IsPublicAddr(netip.MustParseAddr(raw)) {
			t.Errorf("IsPublicAddr(%q) = true, want false", raw)
		}
	}
	if IsPublicAddr(netip.Addr{}) {
		t.Error("IsPublicAddr(zero) = true, want false")
	}
}

func TestParseEgressResponse(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantIPv6 bool
		wantIP   string
		wantCC   string
		wantOK   bool
	}{
		{
			name:   "plain ipv4",
			body:   "223.104.68.142\n",
			wantIP: "223.104.68.142",
			wantOK: true,
		},
		{
			name:     "plain ipv6",
			body:     "2409:8a1e:6c32:1080::4f2a\n",
			wantIPv6: true,
			wantIP:   "2409:8a1e:6c32:1080::4f2a",
			wantOK:   true,
		},
		{
			name:   "json ipip",
			body:   `{"ip":"221.232.8.22"}`,
			wantIP: "221.232.8.22",
			wantOK: true,
		},
		{
			name:   "json bilibili zone",
			body:   `{"code":0,"data":{"addr":"221.232.8.22","country":"中国"}}`,
			wantIP: "221.232.8.22",
			wantOK: true,
		},
		{
			name:   "cloudflare trace ipv4 with loc",
			body:   "fl=21f1\nip=45.76.211.88\nloc=JP\n",
			wantIP: "45.76.211.88",
			wantCC: "JP",
			wantOK: true,
		},
		{
			name:     "cloudflare trace ipv6 ignoring XX",
			body:     "ip=2400:6180:0:d0::19b:d001\nloc=XX\n",
			wantIPv6: true,
			wantIP:   "2400:6180:0:d0::19b:d001",
			wantCC:   "",
			wantOK:   true,
		},
		{
			name:   "reject private ipv4",
			body:   "192.168.1.10\n",
			wantOK: false,
		},
		{
			name:     "reject link-local ipv6",
			body:     "fe80::1\n",
			wantIPv6: true,
			wantOK:   false,
		},
		{
			name:     "reject family mismatch",
			body:     "45.76.211.88\n",
			wantIPv6: true,
			wantOK:   false,
		},
		{
			name:   "reject garbage",
			body:   "<html>blocked</html>",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, cc, ok := ParseEgressResponse([]byte(tc.body), tc.wantIPv6)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (addr=%v, cc=%q)", ok, tc.wantOK, addr, cc)
			}
			if !ok {
				return
			}
			if addr.String() != tc.wantIP {
				t.Errorf("ip = %q, want %q", addr.String(), tc.wantIP)
			}
			if cc != tc.wantCC {
				t.Errorf("cc = %q, want %q", cc, tc.wantCC)
			}
		})
	}
}

func TestFindDefaultProxyURL(t *testing.T) {
	tmpl := &v2ray.Template{
		Inbounds: []coreObj.Inbound{
			{Tag: "http_ipv4", Protocol: "http", Port: 20171},
			{Tag: "socks_ipv4", Protocol: "socks", Port: 20170},
		},
	}
	if got := findDefaultProxyURL(tmpl); got != "socks5://127.0.0.1:20170" {
		t.Fatalf("got %q, want socks5://127.0.0.1:20170", got)
	}

	httpOnly := &v2ray.Template{
		Inbounds: []coreObj.Inbound{
			{Tag: "http", Protocol: "http", Port: 20171},
			{Tag: "rule-socks", Protocol: "socks", Port: 20173},
		},
	}
	if got := findDefaultProxyURL(httpOnly); got != "http://127.0.0.1:20171" {
		t.Fatalf("got %q, want http://127.0.0.1:20171", got)
	}

	none := &v2ray.Template{
		Inbounds: []coreObj.Inbound{
			{Tag: "rule-http", Protocol: "http", Port: 20172},
		},
	}
	if got := findDefaultProxyURL(none); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestGetEgressStoppedFallbackCacheAndCoalescing(t *testing.T) {
	origV4 := directIPv4ProbeURLs
	origV6 := directIPv6ProbeURLs
	origProxyV4 := proxyIPv4ProbeURLs
	origProxyV6 := proxyIPv6ProbeURLs
	origLookup := egressLookupCountries
	origNow := egressNow
	t.Cleanup(func() {
		directIPv4ProbeURLs = origV4
		directIPv6ProbeURLs = origV6
		proxyIPv4ProbeURLs = origProxyV4
		proxyIPv6ProbeURLs = origProxyV6
		egressLookupCountries = origLookup
		egressNow = origNow
		ResetEgressCache()
	})
	ResetEgressCache()

	var proxyCalled atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalled.Add(1)
		_, _ = w.Write([]byte("45.76.211.88\n"))
	}))
	defer proxySrv.Close()

	// Primary direct v4 returns a private IP -> must be rejected and fall back.
	privSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"192.168.1.50"}`))
	}))
	defer privSrv.Close()

	var publicHits atomic.Int32
	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		publicHits.Add(1)
		time.Sleep(25 * time.Millisecond)
		_, _ = w.Write([]byte("ip=223.104.68.142\nloc=CN\n"))
	}))
	defer pubSrv.Close()

	directIPv4ProbeURLs = []string{privSrv.URL, pubSrv.URL}
	directIPv6ProbeURLs = nil // simulate host without IPv6
	proxyIPv4ProbeURLs = []string{proxySrv.URL}
	proxyIPv6ProbeURLs = nil
	egressLookupCountries = func(_ string, addrs []netip.Addr) (map[netip.Addr]string, error) {
		return map[netip.Addr]string{}, nil // force fallback to trace loc=CN
	}

	now := time.Unix(1700000000, 0)
	egressNow = func() time.Time { return now }

	// Concurrent callers must coalesce into one probe flight.
	var wg sync.WaitGroup
	results := make([]EgressResult, 4)
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := GetEgress(context.Background(), EgressOptions{})
			if err != nil {
				t.Errorf("GetEgress[%d] error: %v", idx, err)
				return
			}
			results[idx] = res
		}(i)
	}
	wg.Wait()

	if hits := publicHits.Load(); hits != 1 {
		t.Fatalf("concurrent calls triggered %d probes, want 1", hits)
	}
	if proxyCalled.Load() != 0 {
		t.Fatalf("proxy probe called %d times while core stopped, want 0", proxyCalled.Load())
	}

	got := results[0]
	if got.Direct.IPv4 == nil || got.Direct.IPv4.IP != "223.104.68.142" || got.Direct.IPv4.CountryCode != "CN" {
		t.Fatalf("unexpected direct ipv4: %+v", got.Direct.IPv4)
	}
	if got.Direct.IPv6 != nil {
		t.Fatalf("expected direct ipv6 omitted, got %+v", got.Direct.IPv6)
	}
	if got.Proxy.Running || got.Proxy.UnavailableReason != "stopped" || got.Proxy.IPv4 != nil || got.Proxy.IPv6 != nil {
		t.Fatalf("unexpected stopped proxy result: %+v", got.Proxy)
	}

	// Second call within TTL uses cache without hitting upstream.
	if _, err := GetEgress(context.Background(), EgressOptions{}); err != nil {
		t.Fatalf("cached GetEgress error: %v", err)
	}
	if hits := publicHits.Load(); hits != 1 {
		t.Fatalf("cached call triggered probe, hits=%d want 1", hits)
	}

	// Refresh=true bypasses cache and updates result.
	if _, err := GetEgress(context.Background(), EgressOptions{Refresh: true}); err != nil {
		t.Fatalf("refresh GetEgress error: %v", err)
	}
	if hits := publicHits.Load(); hits != 2 {
		t.Fatalf("refresh call did not re-probe, hits=%d want 2", hits)
	}

	// Advancing clock past TTL expires cache.
	now = now.Add(egressCacheTTL + time.Second)
	if _, err := GetEgress(context.Background(), EgressOptions{}); err != nil {
		t.Fatalf("expired GetEgress error: %v", err)
	}
	if hits := publicHits.Load(); hits != 3 {
		t.Fatalf("expired cache did not re-probe, hits=%d want 3", hits)
	}
}

func TestProbeProxyStackThroughLocalHTTPProxy(t *testing.T) {
	origV4 := proxyIPv4ProbeURLs
	origV6 := proxyIPv6ProbeURLs
	t.Cleanup(func() {
		proxyIPv4ProbeURLs = origV4
		proxyIPv6ProbeURLs = origV6
	})

	// Minimal forward HTTP proxy server returning different responses per host.
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "v4.egress.test":
			_, _ = w.Write([]byte("ip=45.76.211.88\nloc=JP\n"))
		case "v6.egress.test":
			_, _ = w.Write([]byte("ip=2400:6180:0:d0::19b:d001\nloc=JP\n"))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer proxySrv.Close()

	proxyIPv4ProbeURLs = []string{"http://v4.egress.test/cdn-cgi/trace"}
	proxyIPv6ProbeURLs = []string{"http://v6.egress.test/cdn-cgi/trace"}

	v4 := probeProxyStack(context.Background(), proxySrv.URL, false)
	if v4 == nil || v4.addr.String() != "45.76.211.88" || v4.hintCountry != "JP" {
		t.Fatalf("unexpected proxy ipv4 hit: %+v", v4)
	}
	v6 := probeProxyStack(context.Background(), proxySrv.URL, true)
	if v6 == nil || v6.addr.String() != "2400:6180:0:d0::19b:d001" || v6.hintCountry != "JP" {
		t.Fatalf("unexpected proxy ipv6 hit: %+v", v6)
	}
}

func TestEgressCacheInvalidatedOnInPlaceSubscriptionUpdate(t *testing.T) {
	old := resetSubscription(t)
	ResetEgressCache()

	// Seed cache with a synthetic result for the current stopped/connected plan.
	planBefore := buildEgressProbePlan("")
	egressCacheMu.Lock()
	egressCache = &egressCacheEntry{
		key:       planBefore.cacheKey,
		result:    EgressResult{CheckedAt: 12345},
		expiresAt: egressNow().Add(time.Minute),
	}
	egressCacheMu.Unlock()

	// Replace node in-place at the same (Sub=0, ID=1) slot via CommitSubscriptionUpdate.
	plan, err := PrepareSubscriptionUpdate(0, SubscriptionFetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Release()
	if _, err := CommitSubscriptionUpdate(plan, []serverObj.ServerObj{namedTestServer(t, old.Servers[0].ServerObj.GetPort()+1, "server-10001")}, subscriptionMetadata{}, SubscriptionFetchResult{}, false); err != nil {
		t.Fatalf("CommitSubscriptionUpdate failed: %v", err)
	}

	egressCacheMu.Lock()
	cacheAfter := egressCache
	egressCacheMu.Unlock()
	if cacheAfter != nil {
		t.Fatalf("expected egressCache to be invalidated after subscription commit, got %+v", cacheAfter)
	}
}

