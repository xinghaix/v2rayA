package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestMaskECSPrefix_ZeroesHostBits(t *testing.T) {
	builder := NewResponseBuilder()

	t.Run("IPv4 /24 masks host octet", func(t *testing.T) {
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeA)
		builder.AddECSSubnet(m, net.ParseIP("203.0.113.199"))

		opt := m.IsEdns0()
		if opt == nil {
			t.Fatal("expected EDNS0 OPT record")
		}
		var got *dns.EDNS0_SUBNET
		for _, o := range opt.Option {
			if s, ok := o.(*dns.EDNS0_SUBNET); ok {
				got = s
				break
			}
		}
		if got == nil {
			t.Fatal("expected EDNS0_SUBNET option")
		}
		if got.Family != 1 || got.SourceNetmask != 24 {
			t.Fatalf("unexpected family/mask: %d/%d", got.Family, got.SourceNetmask)
		}
		want := net.ParseIP("203.0.113.0").To4()
		if !got.Address.Equal(want) {
			t.Fatalf("expected masked IPv4 %s, got %s", want, got.Address)
		}
		if key := ecsSubnetCacheKey(net.ParseIP("203.0.113.199")); key != "203.0.113.0/24" {
			t.Fatalf("expected cache key 203.0.113.0/24, got %q", key)
		}
	})

	t.Run("IPv6 /48 masks subnet and interface ID", func(t *testing.T) {
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeAAAA)
		builder.AddECSSubnet(m, net.ParseIP("2408:824e:146:4630:abcd:1234:5678:9abc"))

		opt := m.IsEdns0()
		if opt == nil {
			t.Fatal("expected EDNS0 OPT record")
		}
		var got *dns.EDNS0_SUBNET
		for _, o := range opt.Option {
			if s, ok := o.(*dns.EDNS0_SUBNET); ok {
				got = s
				break
			}
		}
		if got == nil {
			t.Fatal("expected EDNS0_SUBNET option")
		}
		if got.Family != 2 || got.SourceNetmask != 48 {
			t.Fatalf("unexpected family/mask: %d/%d", got.Family, got.SourceNetmask)
		}
		want := net.ParseIP("2408:824e:146::")
		if !got.Address.Equal(want) {
			t.Fatalf("expected masked IPv6 %s, got %s", want, got.Address)
		}
		if key := ecsSubnetCacheKey(net.ParseIP("2408:824e:146:4630::1")); key != "2408:824e:146::/48" {
			t.Fatalf("expected cache key 2408:824e:146::/48, got %q", key)
		}
	})
}

func TestShouldAttachECS_ExcludesNonPublicRanges(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"192.168.2.100", false},
		{"10.0.0.5", false},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"100.64.0.1", false},     // CGNAT / Tailscale
		{"100.127.255.254", false}, // CGNAT upper bound
		{"198.18.0.1", false},     // FakeIP / RFC 2544
		{"198.19.255.1", false},   // FakeIP / RFC 2544
		{"fe80::1", false},
		{"fd00::1", false},
		{"::1", false},
		{"1.2.3.4", true},
		{"2408:824e:146:4630::1", true},
	}
	for _, tc := range cases {
		got := shouldAttachECS(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("shouldAttachECS(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if shouldAttachECS(nil) {
		t.Error("shouldAttachECS(nil) must be false")
	}
}

func TestECSPrivacy_ProxiedUpstreamNeverLeaksClientIPv6(t *testing.T) {
	var capturedMu sync.Mutex
	var capturedECS []*dns.EDNS0_SUBNET

	// Mock dispatcher serving DNS over TCP in-memory via net.Pipe.
	dispatcher := &mockDispatcher{
		dispatchFn: func(ctx context.Context, network, addr, proxyTag string) (net.Conn, error) {
			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(serverConn, lenBuf[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(lenBuf[:])
				reqBytes := make([]byte, n)
				if _, err := io.ReadFull(serverConn, reqBytes); err != nil {
					return
				}
				req := new(dns.Msg)
				if err := req.Unpack(reqBytes); err != nil {
					return
				}
				if opt := req.IsEdns0(); opt != nil {
					for _, o := range opt.Option {
						if s, ok := o.(*dns.EDNS0_SUBNET); ok {
							capturedMu.Lock()
							capturedECS = append(capturedECS, s)
							capturedMu.Unlock()
						}
					}
				}
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.IPv4(93, 184, 216, 34),
				}}
				packed, err := resp.Pack()
				if err != nil {
					return
				}
				frame := make([]byte, 2+len(packed))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
				copy(frame[2:], packed)
				_, _ = serverConn.Write(frame)
			}()
			return clientConn, nil
		},
	}

	mgr := NewUpstreamManager([]UpstreamConfig{
		{
			ID:       "foreign",
			Addr:     "8.8.8.8:53",
			Protocol: "tcp",
			ProxyTag: "proxy",
		},
	})
	mgr.SetDispatcher(dispatcher)
	u, ok := mgr.GetUpstream("foreign")
	if !ok {
		t.Fatal("upstream not found")
	}

	query := &DnsQuery{
		Name:     "google.com.",
		QType:    TypeA,
		ClientIP: net.ParseIP("2408:824e:146:4630:1111:2222:3333:4444"),
	}
	resp, err := mgr.ExchangeContext(context.Background(), u, query, 1)
	if err != nil {
		t.Fatalf("ExchangeContext failed: %v", err)
	}
	if resp == nil || len(resp.Answer) == 0 {
		t.Fatal("expected DNS answer")
	}

	capturedMu.Lock()
	leaked := len(capturedECS)
	capturedMu.Unlock()
	if leaked > 0 {
		t.Fatalf("proxied DNS query leaked %d EDNS0_SUBNET option(s): %+v", leaked, capturedECS[0])
	}
}

func TestECSPrivacy_DirectUpstreamSendsMaskedIPv6AndIsolatesCache(t *testing.T) {
	var queries atomic.Int32
	var lastMu sync.Mutex
	var lastECS *dns.EDNS0_SUBNET

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			queries.Add(1)
			var ecs *dns.EDNS0_SUBNET
			if opt := r.IsEdns0(); opt != nil {
				for _, o := range opt.Option {
					if s, ok := o.(*dns.EDNS0_SUBNET); ok {
						ecs = s
					}
				}
			}
			lastMu.Lock()
			lastECS = ecs
			lastMu.Unlock()

			resp := new(dns.Msg)
			resp.SetReply(r)
			ip := net.IPv4(1, 1, 1, 1)
			if ecs != nil && ecs.Address.Equal(net.ParseIP("2409:8a00:1111::")) {
				ip = net.IPv4(2, 2, 2, 2)
			}
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   ip,
			}}
			_ = w.WriteMsg(resp)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	defer srv.Shutdown()

	cfg := &DnsModuleConfig{
		Listener: DnsListenerConfig{
			ListenAddr: "127.0.0.1:0",
			Timeout:    5,
		},
		Upstreams: []UpstreamConfig{
			{ID: "cn", Addr: pc.LocalAddr().String(), Protocol: "udp", ProxyTag: "direct"},
		},
		DefaultUpstream: "cn",
		Cache: CacheConfig{
			Enabled: true,
			Size:    128,
			MinTTL:  60,
			MaxTTL:  3600,
		},
	}
	mod := NewDnsModule(cfg)
	if err := mod.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mod.Stop()

	// Query 1 from subnet A host 1 -> misses cache, sends masked /48 ECS.
	q1 := &DnsQuery{Name: "cdn.cn.", QType: TypeA, ClientIP: net.ParseIP("2408:824e:146:4630::1")}
	r1, err := mod.handler.HandleQuery(context.Background(), q1)
	if err != nil {
		t.Fatalf("q1: %v", err)
	}
	if a := r1.Answer[0].(*dns.A).A; !a.Equal(net.IPv4(1, 1, 1, 1)) {
		t.Fatalf("q1 answer = %s, want 1.1.1.1", a)
	}
	lastMu.Lock()
	if lastECS == nil || lastECS.SourceNetmask != 48 || !lastECS.Address.Equal(net.ParseIP("2408:824e:146::")) {
		t.Fatalf("expected direct upstream to receive masked /48 2408:824e:146::, got %+v", lastECS)
	}
	lastMu.Unlock()

	// Query 2 from same /48 subnet A host 2 -> must hit cache (0 extra upstream queries).
	q2 := &DnsQuery{Name: "cdn.cn.", QType: TypeA, ClientIP: net.ParseIP("2408:824e:146:9999::2")}
	r2, err := mod.handler.HandleQuery(context.Background(), q2)
	if err != nil {
		t.Fatalf("q2: %v", err)
	}
	if !r2.Cached {
		t.Fatal("expected same /48 direct query to hit cache")
	}
	if queries.Load() != 1 {
		t.Fatalf("expected 1 upstream query after same-/48 hit, got %d", queries.Load())
	}

	// Query 3 from different /48 subnet B -> must miss cache and get subnet B's CDN answer.
	q3 := &DnsQuery{Name: "cdn.cn.", QType: TypeA, ClientIP: net.ParseIP("2409:8a00:1111:2222::9")}
	r3, err := mod.handler.HandleQuery(context.Background(), q3)
	if err != nil {
		t.Fatalf("q3: %v", err)
	}
	if r3.Cached {
		t.Fatal("different /48 subnet must not hit subnet A cache entry")
	}
	if a := r3.Answer[0].(*dns.A).A; !a.Equal(net.IPv4(2, 2, 2, 2)) {
		t.Fatalf("q3 answer = %s, want 2.2.2.2", a)
	}
	if queries.Load() != 2 {
		t.Fatalf("expected 2 upstream queries after subnet B miss, got %d", queries.Load())
	}
}

func TestECSCacheKey_ProxiedIgnoresClientIP(t *testing.T) {
	proxied := &UpstreamInstance{Addr: "1.1.1.1:53", ProxyTag: "proxy"}
	q1 := &DnsQuery{Name: "example.com.", QType: TypeA, ClientIP: net.ParseIP("2408:824e:146:4630::1")}
	q2 := &DnsQuery{Name: "example.com.", QType: TypeA, ClientIP: net.ParseIP("2409:8a00:1111:2222::1")}

	k1 := buildCacheKey(q1, proxied)
	k2 := buildCacheKey(q2, proxied)
	if k1.ECSSubnet.IsValid() || k2.ECSSubnet.IsValid() {
		t.Fatalf("proxied cache keys must have empty ECSSubnet, got %q and %q", k1.ECSSubnet.String(), k2.ECSSubnet.String())
	}
	if k1 != k2 {
		t.Fatalf("proxied cache keys should match regardless of client IP: %+v vs %+v", k1, k2)
	}
}

type mockDispatcher struct {
	dispatchFn func(ctx context.Context, network, addr, proxyTag string) (net.Conn, error)
}

func (m *mockDispatcher) Dispatch(ctx context.Context, network, addr, proxyTag string) (net.Conn, error) {
	return m.dispatchFn(ctx, network, addr, proxyTag)
}

func init() {
	// Guard against unused time import if tests are edited.
	_ = time.Second
}
