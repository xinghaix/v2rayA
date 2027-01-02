package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestECSSubnetKeyZeroAlloc(t *testing.T) {
	v6 := net.ParseIP("2408:824e:146:4630:abcd:1234:5678:9abc")
	v4 := net.ParseIP("203.0.113.199")

	if got := ecsSubnetKey(v6).String(); got != "2408:824e:146::/48" {
		t.Fatalf("v6 key = %q, want 2408:824e:146::/48", got)
	}
	if got := ecsSubnetKey(v4).String(); got != "203.0.113.0/24" {
		t.Fatalf("v4 key = %q, want 203.0.113.0/24", got)
	}

	var sink ECSSubnetKey
	allocsV6 := testing.AllocsPerRun(200, func() {
		sink = ecsSubnetKey(v6)
	})
	allocsV4 := testing.AllocsPerRun(200, func() {
		sink = ecsSubnetKey(v4)
	})
	if !sink.IsValid() {
		t.Fatal("sink invalid")
	}
	if allocsV6 != 0 {
		t.Fatalf("ecsSubnetKey(v6) allocs = %.1f, want 0", allocsV6)
	}
	if allocsV4 != 0 {
		t.Fatalf("ecsSubnetKey(v4) allocs = %.1f, want 0", allocsV4)
	}
}

func TestUpstreamIdlePoolReapsExpiredConnections(t *testing.T) {
	u := newUpstreamInstance("tcp1", "127.0.0.1:53", "tcp", "direct", "", false)
	defer u.closeIdleConns()

	c1, s1 := net.Pipe()
	defer s1.Close()
	c2, s2 := net.Pipe()
	defer s2.Close()

	// Seed an already-aged connection at slot 0 and a fresh connection at slot 1.
	u.poolMu.Lock()
	u.idleConns = append(u.idleConns, pooledStreamConn{
		conn:      c1,
		target:    "127.0.0.1:53",
		idleSince: time.Now().Add(-upstreamIdleConnMaxAge - time.Second),
	})
	u.poolMu.Unlock()

	u.putIdleConn("127.0.0.1:53", c2)

	u.poolMu.Lock()
	remaining := len(u.idleConns)
	hasReaper := u.idleReaper != nil
	u.poolMu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected expired slot 0 evicted on putIdleConn, remaining = %d", remaining)
	}
	if !hasReaper {
		t.Fatal("expected idleReaper timer to be armed while pool is non-empty")
	}
	if _, err := c1.Write([]byte("x")); err == nil {
		t.Fatal("expected evicted c1 to be closed")
	}
	if popped := u.popIdleConn("127.0.0.1:53"); popped != c2 {
		t.Fatalf("expected c2 popped, got %v", popped)
	}
	_ = c2.Close()
	u.poolMu.Lock()
	hasReaperAfterPop := u.idleReaper != nil
	u.poolMu.Unlock()
	if hasReaperAfterPop {
		t.Fatal("expected idleReaper timer to stop when pool empties")
	}
}

func TestBootstrapHedgedFallbackAvoidsDeadFirstServerStall(t *testing.T) {
	// Server 1: silent UDP blackhole (never answers).
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()

	// Server 2: healthy fast local DNS responder.
	healthy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer healthy.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := healthy.ReadFrom(buf)
			if err != nil {
				return
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.IPv4(223, 5, 5, 5),
			})
			wire, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = healthy.WriteTo(wire, from)
		}
	}()

	mod := NewDnsModule(DefaultDnsModuleConfig())
	servers := []netip.AddrPort{
		blackhole.LocalAddr().(*net.UDPAddr).AddrPort(),
		healthy.LocalAddr().(*net.UDPAddr).AddrPort(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	ip, _, err := mod.resolveBootstrapDomainWithServers(ctx, "dns.alidns.com", servers)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("resolveBootstrapDomainWithServers failed: %v", err)
	}
	if ip != "223.5.5.5" {
		t.Fatalf("resolved ip = %q, want 223.5.5.5", ip)
	}
	// Serial probing would wait the full 1.5s+ timeout on blackhole before trying healthy.
	if elapsed >= 1200*time.Millisecond {
		t.Fatalf("hedged bootstrap took %v, expected < 1.2s", elapsed)
	}
}
