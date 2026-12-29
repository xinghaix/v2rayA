package dns

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func buildRealisticDNSResponse(name string, ttl uint32) *DnsResponse {
	fqdn := dns.Fqdn(name)
	m := new(dns.Msg)
	m.SetQuestion(fqdn, dns.TypeA)
	m.Response = true
	m.RecursionAvailable = true
	m.Rcode = dns.RcodeSuccess
	rr1, _ := dns.NewRR(fmt.Sprintf("%s %d IN CNAME edge.%s", fqdn, ttl, fqdn))
	rr2, _ := dns.NewRR(fmt.Sprintf("edge.%s %d IN A 93.184.216.34", fqdn, ttl))
	rr3, _ := dns.NewRR(fmt.Sprintf("edge.%s %d IN A 93.184.216.35", fqdn, ttl))
	m.Answer = []dns.RR{rr1, rr2, rr3}
	m.SetEdns0(1232, false)
	return &DnsResponse{
		RawMsg:     m,
		Rcode:      m.Rcode,
		Answer:     m.Answer,
		Additional: m.Extra,
		TTL:        ttl,
		Upstream:   "223.5.5.5:53",
		ProxyTag:   "direct",
	}
}

func TestDnsCache4096EntriesMemoryFootprint(t *testing.T) {
	cfg := &CacheConfig{
		Enabled:       true,
		Size:          4096,
		MinTTL:        60,
		MaxTTL:        86400,
		Prefetch:      true,
		NegativeCache: true,
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	cache := NewDnsCache(cfg)
	for i := 0; i < 4096; i++ {
		name := fmt.Sprintf("svc-%04d.api.example.com.", i)
		key := CacheKey{
			UpstreamAddr: "223.5.5.5:53",
			ProxyTag:     "direct",
			Name:         name,
			QType:        TypeA,
		}
		resp := buildRealisticDNSResponse(name, 300)
		cache.Set(key, resp, 300)
	}

	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	var delta int64
	if after.HeapAlloc >= before.HeapAlloc {
		delta = int64(after.HeapAlloc - before.HeapAlloc)
	}
	objDelta := int64(after.HeapObjects) - int64(before.HeapObjects)
	t.Logf("DnsCache(4096 realistic CNAME+2A+OPT entries): HeapAlloc delta = %.2f KiB (%.2f B/entry), HeapObjects delta = %d",
		float64(delta)/1024, float64(delta)/4096, objDelta)

	if delta > 3500*1024 {
		t.Fatalf("compact DnsCache 4096 entries used %d KiB, expected < 3500 KiB", delta/1024)
	}
	if objDelta > 25000 {
		t.Fatalf("compact DnsCache 4096 entries retained %d heap objects, expected < 25000", objDelta)
	}

	got, ok := cache.Get(CacheKey{
		UpstreamAddr: "223.5.5.5:53",
		ProxyTag:     "direct",
		Name:         "svc-2048.api.example.com.",
		QType:        TypeA,
	})
	if !ok || got == nil || len(got.Answer) != 3 || got.TTL != 300 || !got.Cached {
		t.Fatalf("unexpected cached response: ok=%v resp=%+v", ok, got)
	}
	runtime.KeepAlive(cache)
}

type captureWireResponseWriter struct {
	remote     net.Addr
	rawBytes   []byte
	wroteRaw   bool
	wroteMsg   *dns.Msg
}

func (w *captureWireResponseWriter) LocalAddr() net.Addr  { return w.remote }
func (w *captureWireResponseWriter) RemoteAddr() net.Addr { return w.remote }
func (w *captureWireResponseWriter) WriteMsg(msg *dns.Msg) error {
	w.wroteMsg = msg.Copy()
	b, err := msg.Pack()
	if err != nil {
		return err
	}
	w.rawBytes = b
	w.wroteRaw = false
	return nil
}
func (w *captureWireResponseWriter) Write(b []byte) (int, error) {
	w.rawBytes = append([]byte(nil), b...)
	w.wroteRaw = true
	return len(b), nil
}
func (w *captureWireResponseWriter) Close() error        { return nil }
func (w *captureWireResponseWriter) TsigStatus() error   { return nil }
func (w *captureWireResponseWriter) TsigTimersOnly(bool) {}
func (w *captureWireResponseWriter) Hijack()             {}

func TestDnsListenerDirectWireCacheReplyAndFallbacks(t *testing.T) {
	cfg := DefaultDnsModuleConfig()
	cfg.Cache.MinTTL = 60
	cfg.Upstreams = []UpstreamConfig{
		{ID: "direct-dns", Addr: "127.0.0.1:53535", Protocol: "udp", ProxyTag: "direct"},
	}
	cfg.DefaultUpstream = "direct-dns"
	mod := NewDnsModule(cfg)
	mod.cache = NewDnsCache(&cfg.Cache)
	mod.metrics = NewDnsMetrics()
	mod.upstreamMgr = NewUpstreamManager(cfg.Upstreams)
	router, err := NewRouter([]*DnsRule{
		{ID: "r1", DomainSuffix: []string{"example.com"}, Upstream: "direct-dns", Action: "route"},
	}, cfg.Upstreams, cfg.DefaultUpstream)
	if err != nil {
		t.Fatal(err)
	}
	mod.router = router
	handler := NewDnsHandler(5*time.Second, mod)
	listener := NewDnsListener(&cfg.Listener, handler)
	listener.ctx, listener.cancel = context.WithCancel(context.Background())
	defer listener.cancel()

	// Seed a response carrying an internal loop-token OPT record (which must never leak).
	cachedResp := buildRealisticDNSResponse("www.example.com.", 200)
	cachedResp.RawMsg.IsEdns0().Option = append(cachedResp.RawMsg.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: loopOptionCode, Data: []byte("secret")})
	key := CacheKey{
		UpstreamAddr: "127.0.0.1:53535",
		ProxyTag:     "direct",
		Name:         "www.example.com.",
		QType:        TypeA,
	}
	mod.cache.Set(key, cachedResp, 200)
	entry := mod.cache.entries[key].Value.(*CacheEntry)
	entry.StoredAt = time.Now().Add(-50 * time.Second)
	entry.ExpiresAt = time.Now().Add(150 * time.Second)

	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	t.Run("plain UDP query uses direct wire path with patched ID, RD, TTL, and no OPT", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("www.example.com.", dns.TypeA)
		req.Id = 0x4242
		req.RecursionDesired = false

		w := &captureWireResponseWriter{remote: remote}
		listener.handlePacket(w, req)
		if !w.wroteRaw {
			t.Fatal("expected direct wire write path")
		}
		var reply dns.Msg
		if err := reply.Unpack(w.rawBytes); err != nil {
			t.Fatalf("unpack direct wire reply: %v", err)
		}
		if reply.Id != 0x4242 || reply.RecursionDesired {
			t.Fatalf("reply Id=%#x RD=%v, want 0x4242 false", reply.Id, reply.RecursionDesired)
		}
		if reply.IsEdns0() != nil {
			t.Fatalf("plain query received unexpected OPT record: %+v", reply.IsEdns0())
		}
		if len(reply.Answer) != 3 {
			t.Fatalf("len(Answer) = %d, want 3", len(reply.Answer))
		}
		if ttl := reply.Answer[0].Header().Ttl; ttl < 145 || ttl > 151 {
			t.Fatalf("patched TTL = %d, want ~150", ttl)
		}
	})

	t.Run("EDNS0 query synthesizes clean client-matched OPT on direct wire path", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("www.example.com.", dns.TypeA)
		req.Id = 0x7777
		req.SetEdns0(4096, true)

		w := &captureWireResponseWriter{remote: remote}
		listener.handlePacket(w, req)
		if !w.wroteRaw {
			t.Fatal("expected direct wire write path for EDNS0 query")
		}
		var reply dns.Msg
		if err := reply.Unpack(w.rawBytes); err != nil {
			t.Fatalf("unpack EDNS0 wire reply: %v", err)
		}
		opt := reply.IsEdns0()
		if opt == nil || opt.UDPSize() != 4096 || !opt.Do() || len(opt.Option) != 0 {
			t.Fatalf("unexpected synthesized OPT: %+v", opt)
		}
	})

	t.Run("mixed-case 0x20 query falls back to preserve exact client question case", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("WWw.ExAmPlE.cOm.", dns.TypeA)
		req.Id = 0x8888

		w := &captureWireResponseWriter{remote: remote}
		listener.handlePacket(w, req)
		if w.wroteRaw {
			t.Fatal("expected mixed-case query to fall back to unpacked path")
		}
		var reply dns.Msg
		if err := reply.Unpack(w.rawBytes); err != nil {
			t.Fatalf("unpack fallback reply: %v", err)
		}
		if reply.Question[0].Name != "WWw.ExAmPlE.cOm." {
			t.Fatalf("question name = %q, want WWw.ExAmPlE.cOm.", reply.Question[0].Name)
		}
	})

	t.Run("cached RRSIG falls back to sanitizeForClient so DO=0 drops RRSIG and DO=1 keeps it", func(t *testing.T) {
		sigMsg := new(dns.Msg)
		sigMsg.SetQuestion("sec.example.com.", dns.TypeA)
		sigMsg.Response = true
		sigMsg.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: "sec.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: []byte{1, 2, 3, 4}},
			&dns.RRSIG{
				Hdr:         dns.RR_Header{Name: "sec.example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 120},
				TypeCovered: dns.TypeA,
				Algorithm:   13,
				Labels:      3,
				OrigTtl:     120,
				Expiration:  2000000000,
				Inception:   1700000000,
				KeyTag:      12345,
				SignerName:  "example.com.",
				Signature:   "AAAA",
			},
		}
		sigKey := CacheKey{
			UpstreamAddr: "127.0.0.1:53535",
			ProxyTag:     "direct",
			Name:         "sec.example.com.",
			QType:        TypeA,
		}
		mod.cache.Set(sigKey, &DnsResponse{RawMsg: sigMsg, Rcode: dns.RcodeSuccess, Answer: sigMsg.Answer, TTL: 120}, 120)

		reqNoDO := new(dns.Msg)
		reqNoDO.SetQuestion("sec.example.com.", dns.TypeA)
		reqNoDO.SetEdns0(1232, false)
		w1 := &captureWireResponseWriter{remote: remote}
		listener.handlePacket(w1, reqNoDO)
		var r1 dns.Msg
		if err := r1.Unpack(w1.rawBytes); err != nil {
			t.Fatal(err)
		}
		if len(r1.Answer) != 1 || r1.Answer[0].Header().Rrtype != dns.TypeA {
			t.Fatalf("DO=0 got answers %v, want only A record", r1.Answer)
		}

		reqDO := new(dns.Msg)
		reqDO.SetQuestion("sec.example.com.", dns.TypeA)
		reqDO.SetEdns0(1232, true)
		w2 := &captureWireResponseWriter{remote: remote}
		listener.handlePacket(w2, reqDO)
		var r2 dns.Msg
		if err := r2.Unpack(w2.rawBytes); err != nil {
			t.Fatal(err)
		}
		if len(r2.Answer) != 2 {
			t.Fatalf("DO=1 got %d answers, want 2 (A + RRSIG)", len(r2.Answer))
		}
	})
}

func TestDnsCacheReclaimsExpiredTailBeforeCapacityEviction(t *testing.T) {
	cfg := newTestCacheConfig()
	cfg.Size = 3
	cache := NewDnsCache(cfg)

	k1 := newTestCacheKey("expired-1.example.com", TypeA)
	k2 := newTestCacheKey("live-1.example.com", TypeA)
	k3 := newTestCacheKey("live-2.example.com", TypeA)
	k4 := newTestCacheKey("live-3.example.com", TypeA)

	cache.Set(k1, newTestDNSResponse(k1.Name, TypeA, dns.RcodeSuccess, 300), 300)
	cache.Set(k2, newTestDNSResponse(k2.Name, TypeA, dns.RcodeSuccess, 300), 300)
	cache.Set(k3, newTestDNSResponse(k3.Name, TypeA, dns.RcodeSuccess, 300), 300)

	// Expire the LRU tail entry k1.
	cache.entries[k1].Value.(*CacheEntry).ExpiresAt = time.Now().Add(-time.Second)

	// Inserting k4 should reclaim expired k1 instead of evicting live k2.
	cache.Set(k4, newTestDNSResponse(k4.Name, TypeA, dns.RcodeSuccess, 300), 300)

	if cache.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", cache.Len())
	}
	if _, ok := cache.Get(k2); !ok {
		t.Fatal("live entry k2 was evicted even though tail entry k1 was expired")
	}
	if stats := cache.Stats(); stats.Evictions != 0 {
		t.Fatalf("Evictions = %d, want 0 (expired tail reclamation is not capacity eviction)", stats.Evictions)
	}

	// Expire two entries and verify PruneExpired removes them cleanly.
	cache.entries[k3].Value.(*CacheEntry).ExpiresAt = time.Now().Add(-time.Second)
	cache.entries[k4].Value.(*CacheEntry).ExpiresAt = time.Now().Add(-time.Second)
	if pruned := cache.PruneExpired(); pruned != 2 {
		t.Fatalf("PruneExpired() = %d, want 2", pruned)
	}
	if cache.Len() != 1 {
		t.Fatalf("Len() after PruneExpired = %d, want 1", cache.Len())
	}
}

func BenchmarkDnsCacheGet4096(b *testing.B) {
	cfg := &CacheConfig{
		Enabled:       true,
		Size:          4096,
		MinTTL:        60,
		MaxTTL:        86400,
		Prefetch:      false,
		NegativeCache: true,
	}
	cache := NewDnsCache(cfg)
	keys := make([]CacheKey, 4096)
	for i := 0; i < 4096; i++ {
		name := fmt.Sprintf("svc-%04d.api.example.com.", i)
		keys[i] = CacheKey{
			UpstreamAddr: "223.5.5.5:53",
			ProxyTag:     "direct",
			Name:         name,
			QType:        TypeA,
		}
		cache.Set(keys[i], buildRealisticDNSResponse(name, 300), 300)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, ok := cache.Get(keys[i&4095])
		if !ok || resp == nil {
			b.Fatal("expected cache hit")
		}
	}
}
