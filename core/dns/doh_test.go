package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// a DoH server answering every A query with answerIP
func dohServerWithCert(t *testing.T, dnsNames []string, answerIP string) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	cert, tlsCert := selfSignedCert(t, dnsNames)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a := new(dns.Msg)
		a.SetReply(q)
		a.Answer = append(a.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(answerIP),
		})
		out, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, cert
}

func selfSignedCert(t *testing.T, dnsNames []string) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dns-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        cert,
	}
}

func useTestRootCAs(t *testing.T, certs ...*x509.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	old := dohRootCAs
	dohRootCAs = pool
	t.Cleanup(func() { dohRootCAs = old })
}

// a DoT server answering every A query with answerIP
func dotServerWithCert(t *testing.T, dnsNames []string, answerIP string) (string, *x509.Certificate) {
	t.Helper()
	cert, tlsCert := selfSignedCert(t, dnsNames)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(lenBuf[:])
				reqBuf := make([]byte, n)
				if _, err := io.ReadFull(c, reqBuf); err != nil {
					return
				}
				q := new(dns.Msg)
				if err := q.Unpack(reqBuf); err != nil {
					return
				}
				a := new(dns.Msg)
				a.SetReply(q)
				a.Answer = append(a.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(answerIP),
				})
				out, err := a.Pack()
				if err != nil {
					return
				}
				var respLen [2]byte
				binary.BigEndian.PutUint16(respLen[:], uint16(len(out)))
				_, _ = c.Write(respLen[:])
				_, _ = c.Write(out)
			}(conn)
		}
	}()
	return ln.Addr().String(), cert
}

type recordingDispatcher struct {
	mu      sync.Mutex
	dialed  []string
	tags    []string
	targets map[string]string // requested addr -> real local addr
}

func (d *recordingDispatcher) Dispatch(ctx context.Context, network, addr, proxyTag string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	d.tags = append(d.tags, proxyTag)
	target, ok := d.targets[addr]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unexpected dispatch target %q", addr)
	}
	return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, target)
}

// a DoH server answering every A query with 192.0.2.1
func dohServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv, cert := dohServerWithCert(t, nil, "192.0.2.1")
	useTestRootCAs(t, cert)
	return srv
}

func TestExchangeDoHDirect(t *testing.T) {
	srv := dohServer(t)
	mgr := NewUpstreamManager([]UpstreamConfig{{ID: "doh", Addr: srv.URL + "/dns-query", Protocol: "https"}})
	up, ok := mgr.GetUpstream("doh")
	if !ok {
		t.Fatal("upstream not registered")
	}
	resp, err := mgr.Exchange(up, &DnsQuery{Name: "example.com", QType: TypeA})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.1" {
		t.Fatalf("answer = %v", resp.Answer)
	}
	// the transport is kept: a second query reuses the client
	if _, err := mgr.Exchange(up, &DnsQuery{Name: "example.org", QType: TypeA}); err != nil {
		t.Fatalf("second exchange: %v", err)
	}
}

func TestDialTargetUsesBootstrap(t *testing.T) {
	mgr := NewUpstreamManager(nil)
	mgr.SetBootstrapIPs(map[string]string{"dns.google": "8.8.8.8"})
	if got := mgr.dialTarget("dns.google:443"); got != "8.8.8.8:443" {
		t.Fatalf("dialTarget = %q", got)
	}
	if got := mgr.dialTarget("DNS.GOOGLE.:443"); got != "8.8.8.8:443" {
		t.Fatalf("normalized dialTarget = %q", got)
	}
	if got := mgr.dialTarget("1.1.1.1:443"); got != "1.1.1.1:443" {
		t.Fatalf("dialTarget = %q", got)
	}
}

func TestProxiedDoHAndDoTIgnoreLocalBootstrap(t *testing.T) {
	dohSrv, dohCert := dohServerWithCert(t, []string{"dns.google"}, "192.0.2.11")
	dotAddr, dotCert := dotServerWithCert(t, []string{"cloudflare-dns.com"}, "192.0.2.12")
	useTestRootCAs(t, dohCert, dotCert)

	_, dohPort, _ := net.SplitHostPort(dohSrv.Listener.Addr().String())
	_, dotPort, _ := net.SplitHostPort(dotAddr)

	dohWantDial := net.JoinHostPort("dns.google", dohPort)
	dotWantDial := net.JoinHostPort("cloudflare-dns.com", dotPort)

	disp := &recordingDispatcher{
		targets: map[string]string{
			dohWantDial: dohSrv.Listener.Addr().String(),
			dotWantDial: dotAddr,
		},
	}

	mgr := NewUpstreamManager([]UpstreamConfig{
		{
			ID:         "google-doh",
			Addr:       fmt.Sprintf("https://%s/dns-query", dohWantDial),
			Protocol:   "https",
			ProxyTag:   "proxy",
			ServerName: "dns.google",
		},
		{
			ID:         "cf-dot",
			Addr:       dotWantDial,
			Protocol:   "tcp-tls",
			ProxyTag:   "PROXY-JP",
			ServerName: "cloudflare-dns.com",
		},
	})
	mgr.SetDispatcher(disp)
	// Simulate poisoned local bootstrap entries and a resolver that must never run for proxied upstreams.
	mgr.SetBootstrapIPs(map[string]string{
		"dns.google":         "198.51.100.99",
		"cloudflare-dns.com": "198.51.100.99",
	})
	mgr.SetBootstrapResolver(func(ctx context.Context, host string) (string, time.Duration, error) {
		t.Errorf("BootstrapResolver must not be called for proxied upstream %q", host)
		return "", 0, errors.New("unexpected bootstrap")
	})

	dohUp, _ := mgr.GetUpstream("google-doh")
	resp, err := mgr.Exchange(dohUp, &DnsQuery{Name: "openai.com", QType: TypeA})
	if err != nil {
		t.Fatalf("proxied DoH exchange failed: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.11" {
		t.Fatalf("proxied DoH answer = %v", resp.Answer)
	}

	dotUp, _ := mgr.GetUpstream("cf-dot")
	resp, err = mgr.Exchange(dotUp, &DnsQuery{Name: "github.com", QType: TypeA})
	if err != nil {
		t.Fatalf("proxied DoT exchange failed: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.12" {
		t.Fatalf("proxied DoT answer = %v", resp.Answer)
	}

	disp.mu.Lock()
	defer disp.mu.Unlock()
	if len(disp.dialed) != 2 || disp.dialed[0] != dohWantDial || disp.dialed[1] != dotWantDial {
		t.Fatalf("dispatcher dialed = %v, want [%s %s]", disp.dialed, dohWantDial, dotWantDial)
	}
}

func TestSameHostnameDirectAndProxiedStayIsolated(t *testing.T) {
	directSrv, directCert := dohServerWithCert(t, []string{"shared.dns.test"}, "192.0.2.21")
	proxySrv, proxyCert := dohServerWithCert(t, []string{"shared.dns.test"}, "192.0.2.22")
	useTestRootCAs(t, directCert, proxyCert)

	_, directPort, _ := net.SplitHostPort(directSrv.Listener.Addr().String())
	_, proxyPort, _ := net.SplitHostPort(proxySrv.Listener.Addr().String())
	proxyWantDial := net.JoinHostPort("shared.dns.test", proxyPort)

	disp := &recordingDispatcher{
		targets: map[string]string{
			proxyWantDial: proxySrv.Listener.Addr().String(),
		},
	}

	mgr := NewUpstreamManager([]UpstreamConfig{
		{
			ID:       "shared-direct",
			Addr:     fmt.Sprintf("https://shared.dns.test:%s/dns-query", directPort),
			Protocol: "https",
			ProxyTag: "direct",
		},
		{
			ID:       "shared-proxy",
			Addr:     fmt.Sprintf("https://shared.dns.test:%s/dns-query", proxyPort),
			Protocol: "https",
			ProxyTag: "proxy",
		},
	})
	mgr.SetDispatcher(disp)
	mgr.SetBootstrapIPs(map[string]string{"shared.dns.test": "127.0.0.1"})

	directUp, _ := mgr.GetUpstream("shared-direct")
	resp, err := mgr.Exchange(directUp, &DnsQuery{Name: "cn.example", QType: TypeA})
	if err != nil {
		t.Fatalf("direct exchange failed: %v", err)
	}
	if resp.Answer[0].(*dns.A).A.String() != "192.0.2.21" {
		t.Fatalf("direct answer = %v, want 192.0.2.21", resp.Answer)
	}

	proxyUp, _ := mgr.GetUpstream("shared-proxy")
	resp, err = mgr.Exchange(proxyUp, &DnsQuery{Name: "global.example", QType: TypeA})
	if err != nil {
		t.Fatalf("proxy exchange failed: %v", err)
	}
	if resp.Answer[0].(*dns.A).A.String() != "192.0.2.22" {
		t.Fatalf("proxy answer = %v, want 192.0.2.22", resp.Answer)
	}

	disp.mu.Lock()
	defer disp.mu.Unlock()
	if len(disp.dialed) != 1 || disp.dialed[0] != proxyWantDial {
		t.Fatalf("proxied upstream did not dial raw hostname: %v", disp.dialed)
	}
}

func TestDirectDoHAndDoTLazyBootstrapFailClosedAndRecover(t *testing.T) {
	dohSrv, dohCert := dohServerWithCert(t, []string{"ali.dns.test"}, "192.0.2.31")
	dotAddr, dotCert := dotServerWithCert(t, []string{"ali.dns.test"}, "192.0.2.32")
	useTestRootCAs(t, dohCert, dotCert)

	_, dohPort, _ := net.SplitHostPort(dohSrv.Listener.Addr().String())
	_, dotPort, _ := net.SplitHostPort(dotAddr)

	mgr := NewUpstreamManager([]UpstreamConfig{
		{
			ID:       "ali-doh",
			Addr:     fmt.Sprintf("https://ali.dns.test:%s/dns-query", dohPort),
			Protocol: "https",
			ProxyTag: "direct",
		},
		{
			ID:         "ali-dot",
			Addr:       net.JoinHostPort("ali.dns.test", dotPort),
			Protocol:   "tcp-tls",
			ProxyTag:   "direct",
			ServerName: "ali.dns.test",
		},
	})

	var online atomic.Bool
	var calls atomic.Int32
	mgr.SetBootstrapResolver(func(ctx context.Context, host string) (string, time.Duration, error) {
		calls.Add(1)
		if !online.Load() {
			return "", 0, errors.New("network unreachable")
		}
		return "127.0.0.1", 120 * time.Second, nil
	})

	dohUp, _ := mgr.GetUpstream("ali-doh")
	dotUp, _ := mgr.GetUpstream("ali-dot")

	// Offline: must fail closed with bootstrap error instead of falling back to OS resolv.conf.
	if _, err := mgr.Exchange(dohUp, &DnsQuery{Name: "qq.com", QType: TypeA}); err == nil || !strings.Contains(err.Error(), "dns bootstrap") {
		t.Fatalf("offline direct DoH err = %v, want dns bootstrap error", err)
	}
	if _, err := mgr.Exchange(dotUp, &DnsQuery{Name: "qq.com", QType: TypeA}); err == nil || !strings.Contains(err.Error(), "dns bootstrap") {
		t.Fatalf("offline direct DoT err = %v, want dns bootstrap error", err)
	}

	// Come online: next queries lazily bootstrap once and succeed.
	online.Store(true)
	callsBefore := calls.Load()

	resp, err := mgr.Exchange(dohUp, &DnsQuery{Name: "qq.com", QType: TypeA})
	if err != nil {
		t.Fatalf("recovered direct DoH failed: %v", err)
	}
	if resp.Answer[0].(*dns.A).A.String() != "192.0.2.31" {
		t.Fatalf("direct DoH answer = %v", resp.Answer)
	}

	// Cached IP is reused for DoT and subsequent DoH queries without re-bootstrapping.
	resp, err = mgr.Exchange(dotUp, &DnsQuery{Name: "baidu.com", QType: TypeA})
	if err != nil {
		t.Fatalf("recovered direct DoT failed: %v", err)
	}
	if resp.Answer[0].(*dns.A).A.String() != "192.0.2.32" {
		t.Fatalf("direct DoT answer = %v", resp.Answer)
	}
	if got := calls.Load() - callsBefore; got != 1 {
		t.Fatalf("bootstrap resolver called %d times after recovery, want 1 (cached)", got)
	}
}

func TestDirectBootstrapSingleFlightAndTTLRefresh(t *testing.T) {
	mgr := NewUpstreamManager(nil)
	var calls atomic.Int32
	gate := make(chan struct{})
	var targetIP atomic.Value
	targetIP.Store("192.0.2.41")

	mgr.SetBootstrapResolver(func(ctx context.Context, host string) (string, time.Duration, error) {
		calls.Add(1)
		<-gate
		return targetIP.Load().(string), 60 * time.Second, nil
	})

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := mgr.resolveDirectTarget(context.Background(), "concurrent.dns.test:443")
			if err != nil {
				errs <- err
				return
			}
			if got != "192.0.2.41:443" {
				errs <- fmt.Errorf("got %q, want 192.0.2.41:443", got)
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("single-flight bootstrap calls = %d, want 1", got)
	}

	// Fresh entry respects cooldown on invalidation.
	mgr.invalidateBootstrap("concurrent.dns.test:443", "192.0.2.41")
	if got := mgr.dialTarget("concurrent.dns.test:443"); got != "192.0.2.41:443" {
		t.Fatalf("fresh entry was invalidated during cooldown: %q", got)
	}

	// Aged entry invalidates cleanly and resolves rotated IP on next lookup.
	mgr.mu.Lock()
	e := mgr.bootstrapEntries["concurrent.dns.test"]
	e.resolvedAt = time.Now().Add(-bootstrapRefreshCooldown - time.Second)
	mgr.bootstrapEntries["concurrent.dns.test"] = e
	mgr.mu.Unlock()

	targetIP.Store("192.0.2.42")
	mgr.invalidateBootstrap("concurrent.dns.test:443", "192.0.2.41")
	got, err := mgr.resolveDirectTarget(context.Background(), "concurrent.dns.test:443")
	if err != nil || got != "192.0.2.42:443" {
		t.Fatalf("rotated resolve = (%q, %v), want 192.0.2.42:443", got, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("bootstrap calls after rotation = %d, want 2", calls.Load())
	}

	// Expired entry refreshes automatically.
	mgr.mu.Lock()
	e = mgr.bootstrapEntries["concurrent.dns.test"]
	e.expiresAt = time.Now().Add(-time.Second)
	mgr.bootstrapEntries["concurrent.dns.test"] = e
	mgr.mu.Unlock()

	targetIP.Store("192.0.2.43")
	got, err = mgr.resolveDirectTarget(context.Background(), "concurrent.dns.test:443")
	if err != nil || got != "192.0.2.43:443" {
		t.Fatalf("expired resolve = (%q, %v), want 192.0.2.43:443", got, err)
	}
	if calls.Load() != 3 {
		t.Fatalf("bootstrap calls after TTL expiry = %d, want 3", calls.Load())
	}
}

func TestDnsModuleBootstrapIsolationAndLazyRecovery(t *testing.T) {
	oldPublic := wellKnownPublicDns
	wellKnownPublicDns = nil
	oldSysDNS := getSystemDNS
	getSystemDNS = func() []netip.AddrPort { return nil }
	t.Cleanup(func() {
		wellKnownPublicDns = oldPublic
		getSystemDNS = oldSysDNS
	})

	directSrv, directCert := dohServerWithCert(t, []string{"direct.doh.test"}, "192.0.2.51")
	proxySrv, proxyCert := dohServerWithCert(t, []string{"proxied.doh.test"}, "192.0.2.52")
	useTestRootCAs(t, directCert, proxyCert)

	_, directPort, _ := net.SplitHostPort(directSrv.Listener.Addr().String())
	_, proxyPort, _ := net.SplitHostPort(proxySrv.Listener.Addr().String())
	proxyWantDial := net.JoinHostPort("proxied.doh.test", proxyPort)

	// Fake UDP bootstrap DNS server: records every query and toggles online/offline.
	var bootstrapOnline atomic.Bool
	var bootMu sync.Mutex
	var bootQueries []string
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bootSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 {
				name := strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
				bootMu.Lock()
				bootQueries = append(bootQueries, name)
				bootMu.Unlock()
				if !bootstrapOnline.Load() {
					resp.Rcode = dns.RcodeServerFailure
				} else if name == "direct.doh.test" && r.Question[0].Qtype == dns.TypeA {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
						A:   net.ParseIP("127.0.0.1"),
					})
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = bootSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = bootSrv.Shutdown() })

	// Pick a free listener port for DnsModule.
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := probe.LocalAddr().String()
	_ = probe.Close()

	disp := &recordingDispatcher{
		targets: map[string]string{
			proxyWantDial: proxySrv.Listener.Addr().String(),
		},
	}

	cfg := DefaultDnsModuleConfig()
	cfg.Listener.ListenAddr = listenAddr
	cfg.Cache.Enabled = false
	// Intentionally include proxied.doh.test in Bootstrap to prove module.go filters it out.
	cfg.Bootstrap = []string{"direct.doh.test", "proxied.doh.test"}
	cfg.BootstrapDns = []string{listenAddr, "127.2.0.17:53", pc.LocalAddr().String()}
	cfg.Upstreams = []UpstreamConfig{
		{
			ID:       "u-direct",
			Addr:     fmt.Sprintf("https://direct.doh.test:%s/dns-query", directPort),
			Protocol: "https",
			ProxyTag: "direct",
		},
		{
			ID:       "u-proxy",
			Addr:     fmt.Sprintf("https://proxied.doh.test:%s/dns-query", proxyPort),
			Protocol: "https",
			ProxyTag: "proxy",
		},
	}
	cfg.Rules = []RuleConfig{
		{ID: "r-direct", Domain: []string{"cn.example"}, Upstream: "u-direct"},
	}
	cfg.DefaultUpstream = "u-proxy"

	mod := NewDnsModule(cfg)
	mod.SetDispatcher(disp)
	if err := mod.Start(); err != nil {
		t.Fatalf("DnsModule.Start: %v", err)
	}
	t.Cleanup(func() { _ = mod.Stop() })

	// Verify self addresses are filtered out of collectBootstrapDns.
	if ap, err := netip.ParseAddrPort(listenAddr); err != nil || !mod.isOwnAddress(ap) {
		t.Fatalf("expected own listener %s to be recognized as self address", listenAddr)
	}
	for _, srv := range mod.collectBootstrapDns() {
		if srv.String() == listenAddr || srv.String() == "127.2.0.17:53" {
			t.Fatalf("collectBootstrapDns kept own address %s", srv)
		}
	}

	// Proxied DoH must work immediately even while local bootstrap DNS is offline.
	proxyResp, err := mod.handler.HandleQuery(context.Background(), &DnsQuery{Name: "global.example", QType: TypeA})
	if err != nil {
		t.Fatalf("proxied query failed: %v", err)
	}
	if proxyResp.Answer[0].(*dns.A).A.String() != "192.0.2.52" {
		t.Fatalf("proxied answer = %v, want 192.0.2.52", proxyResp.Answer)
	}

	// Direct DoH fails closed while bootstrap DNS is offline.
	if _, err := mod.handler.HandleQuery(context.Background(), &DnsQuery{Name: "cn.example", QType: TypeA}); err == nil {
		t.Fatal("expected direct query to fail while bootstrap DNS is offline")
	}

	// Bring bootstrap DNS online: direct DoH recovers lazily on next query.
	bootstrapOnline.Store(true)
	directResp, err := mod.handler.HandleQuery(context.Background(), &DnsQuery{Name: "cn.example", QType: TypeA})
	if err != nil {
		t.Fatalf("direct query failed after bootstrap recovery: %v", err)
	}
	if directResp.Answer[0].(*dns.A).A.String() != "192.0.2.51" {
		t.Fatalf("direct answer = %v, want 192.0.2.51", directResp.Answer)
	}

	// Proxied domain must NEVER have been queried via local bootstrap DNS.
	bootMu.Lock()
	queriesCopy := append([]string(nil), bootQueries...)
	bootMu.Unlock()
	for _, q := range queriesCopy {
		if q == "proxied.doh.test" {
			t.Fatalf("proxied domain leaked to local bootstrap DNS: %v", queriesCopy)
		}
	}
}

func TestPooledStreamConcurrencyBoundAndReuse(t *testing.T) {
	x509Cert, tlsCert := selfSignedCert(t, []string{"dot-burst.dns.test"})
	useTestRootCAs(t, x509Cert)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var totalAccepted atomic.Int32
	var activeConns atomic.Int32
	var peakActive atomic.Int32
	var inFlightQueries atomic.Int32
	var peakInFlight atomic.Int32

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			totalAccepted.Add(1)
			cur := activeConns.Add(1)
			for {
				prev := peakActive.Load()
				if cur <= prev || peakActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			go func(c net.Conn) {
				defer func() {
					activeConns.Add(-1)
					_ = c.Close()
				}()
				for {
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					n := int(lenBuf[0])<<8 | int(lenBuf[1])
					payload := make([]byte, n)
					if _, err := io.ReadFull(c, payload); err != nil {
						return
					}
					req := new(dns.Msg)
					if err := req.Unpack(payload); err != nil {
						return
					}
					qCur := inFlightQueries.Add(1)
					for {
						prev := peakInFlight.Load()
						if qCur <= prev || peakInFlight.CompareAndSwap(prev, qCur) {
							break
						}
					}
					time.Sleep(15 * time.Millisecond)
					inFlightQueries.Add(-1)

					resp := new(dns.Msg)
					resp.SetReply(req)
					resp.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("192.0.2.77"),
					}}
					wire, err := resp.Pack()
					if err != nil {
						return
					}
					frame := make([]byte, 2+len(wire))
					frame[0] = byte(len(wire) >> 8)
					frame[1] = byte(len(wire))
					copy(frame[2:], wire)
					if _, err := c.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	mgr := NewUpstreamManager([]UpstreamConfig{{
		ID:         "dot-burst",
		Addr:       net.JoinHostPort("dot-burst.dns.test", port),
		Protocol:   "tcp-tls",
		ProxyTag:   "direct",
		ServerName: "dot-burst.dns.test",
	}})
	t.Cleanup(mgr.Close)
	mgr.SetBootstrapIPs(map[string]string{"dot-burst.dns.test": "127.0.0.1"})
	up, ok := mgr.GetUpstream("dot-burst")
	if !ok {
		t.Fatal("upstream not found")
	}

	const burst = 48
	var wg sync.WaitGroup
	errs := make(chan error, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resp, err := mgr.ExchangeContext(context.Background(), up, &DnsQuery{
				Name:  fmt.Sprintf("q%d.burst.example", idx),
				QType: TypeA,
			}, 1)
			if err != nil {
				errs <- err
				return
			}
			if len(resp.Answer) == 0 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.77" {
				errs <- fmt.Errorf("unexpected answer %v", resp.Answer)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("burst query failed: %v", err)
	}
	if got := peakInFlight.Load(); got > maxConcurrentStreamConns {
		t.Fatalf("peak in-flight DoT queries = %d, want <= %d", got, maxConcurrentStreamConns)
	}
	if got := totalAccepted.Load(); got > maxConcurrentStreamConns {
		t.Fatalf("total TLS handshakes for %d burst queries = %d, want <= %d (pooled reuse)", burst, got, maxConcurrentStreamConns)
	}

	// Verify waiting on a full semaphore honors ctx cancellation cleanly without leaking slots.
	for i := 0; i < maxConcurrentStreamConns; i++ {
		if err := up.acquireStreamSlot(context.Background()); err != nil {
			t.Fatalf("fill slot %d: %v", i, err)
		}
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := up.acquireStreamSlot(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("full semaphore acquire err = %v, want DeadlineExceeded", err)
	}
	for i := 0; i < maxConcurrentStreamConns; i++ {
		up.releaseStreamSlot()
	}
	// Slot must be usable again.
	if err := up.acquireStreamSlot(context.Background()); err != nil {
		t.Fatalf("re-acquire after release failed: %v", err)
	}
	up.releaseStreamSlot()
}

func TestDoHNon200DrainsBodyAndReusesConnection(t *testing.T) {
	x509Cert, tlsCert := selfSignedCert(t, []string{"doh-drain.dns.test"})
	useTestRootCAs(t, x509Cert)

	var reqCount atomic.Int32
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		body, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(strings.Repeat("upstream error ", 32)))
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(body); err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.88"),
		}}
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	// Force HTTP/1.1 keep-alive so connection reuse depends directly on draining non-200 bodies.
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, NextProtos: []string{"http/1.1"}}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	mgr := NewUpstreamManager([]UpstreamConfig{{
		ID:       "doh-drain",
		Addr:     fmt.Sprintf("https://doh-drain.dns.test:%s/dns-query", port),
		Protocol: "https",
		ProxyTag: "direct",
	}})
	t.Cleanup(mgr.Close)
	mgr.SetBootstrapIPs(map[string]string{"doh-drain.dns.test": "127.0.0.1"})
	up, _ := mgr.GetUpstream("doh-drain")

	// Request 1 returns HTTP 502 with body.
	if _, err := mgr.ExchangeContext(context.Background(), up, &DnsQuery{Name: "err.example", QType: TypeA}, 1); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("first DoH err = %v, want HTTP 502", err)
	}
	// Request 2 returns HTTP 200 and must reuse the same keep-alive TLS connection.
	resp, err := mgr.ExchangeContext(context.Background(), up, &DnsQuery{Name: "ok.example", QType: TypeA}, 1)
	if err != nil {
		t.Fatalf("second DoH failed: %v", err)
	}
	if resp.Answer[0].(*dns.A).A.String() != "192.0.2.88" {
		t.Fatalf("second DoH answer = %v, want 192.0.2.88", resp.Answer)
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("HTTP/1.1 DoH opened %d connections across 502 -> 200, want 1 (body drained & connection reused)", got)
	}
}
