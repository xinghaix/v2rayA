// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"context"
	"encoding/binary"
	stdnet "net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAllocPumpBuffersBoundedMemoryAndNonOverlappingCaps(t *testing.T) {
	devBufs := allocDeviceReadBuffers(128, 1500)
	if len(devBufs) != 128 {
		t.Fatalf("len(devBufs) = %d, want 128", len(devBufs))
	}
	if len(devBufs[0]) < packetOffset+maxPacketSize {
		t.Fatalf("devBufs[0] len = %d, want >= %d", len(devBufs[0]), packetOffset+maxPacketSize)
	}
	var devTotal int
	for i, b := range devBufs {
		devTotal += cap(b)
		if cap(b) != len(b) {
			t.Fatalf("devBufs[%d] cap=%d != len=%d (must have tight 3-index cap)", i, cap(b), len(b))
		}
		if i > 0 && len(b) < packetOffset+1500 {
			t.Fatalf("devBufs[%d] len=%d < MTU+offset", i, len(b))
		}
	}
	if devTotal > 1*1024*1024 {
		t.Fatalf("devBufs total capacity = %d bytes (> 1 MiB); expected bounded slab", devTotal)
	}

	stackBufs, batch := allocStackWriteBuffers(128, 64)
	if batch != 64 || len(stackBufs) != 64 {
		t.Fatalf("stackBufs batch=%d len=%d, want 64", batch, len(stackBufs))
	}
	wantFull := packetOffset + maxPacketSize
	var stackTotal int
	for i, b := range stackBufs {
		stackTotal += cap(b)
		if len(b) != wantFull {
			t.Fatalf("stackBufs[%d] len=%d, want %d for full 64 KiB GRO", i, len(b), wantFull)
		}
		if cap(b) != len(b) {
			t.Fatalf("stackBufs[%d] cap=%d != len=%d", i, cap(b), len(b))
		}
		// Ensure GRO append on a resliced prefix cannot spill into the next slot.
		prefix := b[:packetOffset+1500]
		if cap(prefix) != len(b) {
			t.Fatalf("stackBufs[%d] prefix cap=%d != slot len=%d", i, cap(prefix), len(b))
		}
	}
	if stackTotal > 5*1024*1024 {
		t.Fatalf("stackBufs total capacity = %d bytes (> 5 MiB); expected min(devBatch, stackBatch) bounded slab", stackTotal)
	}
}

func TestDNSHijackUDPMuxSingleSocketImmediateRelease(t *testing.T) {
	pc, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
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
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   stdnet.IPv4(93, 184, 216, 34),
			})
			wire, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(wire, from)
		}
	}()

	d := newFakeDispatcher()
	f := newForwarder(context.Background(), d)
	f.dns = newDNSHijack(pc.LocalAddr().String())
	defer f.dns.close()
	h := f.handlers()

	const count = 64
	resolver := netip.MustParseAddrPort("8.8.8.8:53")
	replies := make(chan uint16, count)

	for i := 0; i < count; i++ {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.Id = uint16(0x1000 + i)
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		src := netip.AddrPortFrom(netip.MustParseAddr("10.0.85.2"), uint16(40000+i))
		h.UDP(Flow{Source: src, Destination: resolver}, wire, func(p []byte, from netip.AddrPort) error {
			if from != resolver {
				t.Errorf("reply source = %v, want %v", from, resolver)
			}
			if len(p) < 2 {
				t.Errorf("short DNS reply: %d", len(p))
				return nil
			}
			replies <- binary.BigEndian.Uint16(p[:2])
			return nil
		})
	}

	gotIDs := make(map[uint16]bool, count)
	deadline := time.After(3 * time.Second)
	for len(gotIDs) < count {
		select {
		case id := <-replies:
			gotIDs[id] = true
		case <-deadline:
			t.Fatalf("received only %d/%d DNS replies", len(gotIDs), count)
		}
	}

	f.dns.mu.Lock()
	pendingCount := len(f.dns.pending)
	legacySessions := len(f.dns.sessions)
	hasMux := f.dns.muxConn != nil
	f.dns.mu.Unlock()
	if !hasMux {
		t.Fatal("expected shared muxConn to be used for standard DNS queries")
	}
	if pendingCount != 0 {
		t.Fatalf("expected 0 pending queries immediately after replies, got %d", pendingCount)
	}
	if legacySessions != 0 {
		t.Fatalf("expected 0 per-flow legacy sessions, got %d", legacySessions)
	}
}

func TestExactSocketInodeMatchesLiveTCPFlow(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only sock_diag exact lookup test")
	}
	l, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	c, err := stdnet.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	flow := Flow{
		Source:      c.LocalAddr().(*stdnet.TCPAddr).AddrPort(),
		Destination: c.RemoteAddr().(*stdnet.TCPAddr).AddrPort(),
	}
	wantInode, err := socketInode("tcp", flow.Source)
	if err != nil || wantInode == 0 {
		t.Skipf("socketInode unavailable: inode=%d err=%v", wantInode, err)
	}
	// Verify procNetSocketInode byte-prefilter finds the live socket directly.
	if procInode, procErr := procNetSocketInode("tcp", false, flow.Source.Addr().Unmap(), flow.Source.Port()); procErr != nil || procInode != wantInode {
		t.Fatalf("procNetSocketInode = (%d, %v), want (%d, nil)", procInode, procErr, wantInode)
	}
	// Verify exact sock_diag when the kernel has tcp_diag enabled.
	if _, diagErr := socketInodeFamily("tcp", 2 /* AF_INET */, flow.Source.Addr().Unmap(), flow.Source.Port()); diagErr != nil {
		t.Skipf("kernel tcp_diag unavailable (%v); verified /proc/net/tcp fast path", diagErr)
	}
	gotInode, ok, err := exactSocketInode("tcp", flow)
	if err != nil || !ok || gotInode != wantInode {
		t.Fatalf("exactSocketInode = (%d, %v, %v), want (%d, true, nil)", gotInode, ok, err, wantInode)
	}
}

func BenchmarkProcScanInodeNotExcludedProductionNames(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("linux-only")
	}
	l, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	inode := firstSelfSocketInode(b)
	excl := newExclusion([]string{"v2raya", "v2raya_core"}, []uint32{uint32(1 << 20)})

	// Warm the PID name cache once (steady-state behavior).
	_ = inodeExcluded(inode, excl.selfPids, excl.names)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if inodeExcluded(inode, excl.selfPids, excl.names) {
			b.Fatal("unexpected exclusion")
		}
	}
}
