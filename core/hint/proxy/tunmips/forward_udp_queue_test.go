// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestUDPPacketQueueGrowWrapShrinkAndDrop(t *testing.T) {
	q := newUDPPacketQueue()
	dest := netip.MustParseAddrPort("1.1.1.1:443")

	// Initial queue allocates no slot backing slice.
	if len(q.buf) != 0 {
		t.Fatalf("expected empty initial slice, got len=%d", len(q.buf))
	}

	// Push and pop a few items first to force head > 0 before growing (wrap-around path).
	for i := 0; i < 3; i++ {
		b := buf.New()
		_ = b.WriteByte(byte(i))
		if !q.push(udpPacket{buf: b, dest: dest}) {
			t.Fatalf("push %d failed", i)
		}
	}
	for i := 0; i < 2; i++ {
		pkt, ok := q.pop()
		if !ok || pkt.buf == nil || pkt.buf.Byte(0) != byte(i) {
			t.Fatalf("pop %d unexpected: ok=%v pkt=%+v", i, ok, pkt)
		}
		pkt.release()
	}

	// Fill up to udpQueue total (1 already queued + udpQueue-1 more).
	for i := 3; i < udpQueue+2; i++ {
		b := buf.New()
		_ = b.WriteByte(byte(i & 0xff))
		if !q.push(udpPacket{buf: b, dest: dest}) {
			t.Fatalf("push %d failed while below cap", i)
		}
	}

	// Next push must drop cleanly and release the pooled buffer.
	overflow := buf.New()
	_ = overflow.WriteByte(0xee)
	if q.push(udpPacket{buf: overflow, dest: dest}) {
		t.Fatalf("expected overflow push to be dropped at cap=%d", udpQueue)
	}

	// Drain all udpQueue items and verify strict FIFO ordering.
	for i := 2; i < udpQueue+2; i++ {
		pkt, ok := q.pop()
		if !ok {
			t.Fatalf("expected item %d", i)
		}
		if pkt.buf == nil || pkt.buf.Byte(0) != byte(i&0xff) {
			t.Fatalf("FIFO mismatch at %d: got %v", i, pkt.buf.Bytes())
		}
		pkt.release()
	}

	// After draining from cap=1024 (>64), backing slice should shrink back to nil.
	q.mu.Lock()
	bufLen := len(q.buf)
	q.mu.Unlock()
	if bufLen != 0 {
		t.Fatalf("expected drained queue backing slice to shrink to 0, got %d", bufLen)
	}

	// close() must wake a blocked pop() immediately.
	done := make(chan bool, 1)
	go func() {
		_, ok := q.pop()
		done <- ok
	}()
	time.Sleep(10 * time.Millisecond)
	q.close()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("expected pop after close to return ok=false")
		}
	case <-time.After(time.Second):
		t.Fatal("pop did not wake up after close")
	}
}

func TestUDPSessionsLazyReplyDetachesOncePerFlow(t *testing.T) {
	d := newFakeDispatcher()
	f := newForwarder(context.Background(), d)

	src := netip.MustParseAddrPort("10.0.85.2:41234")
	dst1 := netip.MustParseAddrPort("1.1.1.1:443")
	dst2 := netip.MustParseAddrPort("8.8.8.8:443")

	var detachCalls atomic.Int64
	var replyCount atomic.Int64
	detach := func() (replyFunc, error) {
		detachCalls.Add(1)
		return func(payload []byte, from netip.AddrPort) error {
			replyCount.Add(1)
			return nil
		}, nil
	}

	const totalPackets = 100
	for i := 0; i < totalPackets; i++ {
		dst := dst1
		if i%2 == 1 {
			dst = dst2
		}
		f.udp.handlePacketLazy(Flow{Source: src, Destination: dst}, []byte("quic-pkt"), detach)
	}

	if got := detachCalls.Load(); got != 1 {
		t.Fatalf("expected detachReply to be called once for %d packets on same flow, got %d", totalPackets, got)
	}

	call := d.next(t)
	for i := 0; i < totalPackets; i++ {
		mb, err := call.link.Reader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer %d: %v", i, err)
		}
		if len(mb) != 1 {
			t.Fatalf("packet %d: expected single-datagram MultiBuffer, got len=%d", i, len(mb))
		}
		wantIP := "1.1.1.1"
		if i%2 == 1 {
			wantIP = "8.8.8.8"
		}
		if mb[0].UDP == nil || mb[0].UDP.Address.IP().String() != wantIP {
			t.Fatalf("packet %d: unexpected UDP dest %v, want %s", i, mb[0].UDP, wantIP)
		}
		buf.ReleaseMulti(mb)
	}

	// Verify reply still uses the detached responder from packet 1.
	b := buf.New()
	_, _ = b.Write([]byte("pong"))
	if err := call.link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("WriteMultiBuffer: %v", err)
	}
	if replyCount.Load() != 1 {
		t.Fatalf("expected 1 reply, got %d", replyCount.Load())
	}

	close(d.hold)
}

func TestMipsStackUDPWithLazyReplyFullCone(t *testing.T) {
	d := newFakeDispatcher()
	f := newForwarder(context.Background(), d)
	dev := startTestStack(t, f.handlers())

	src := netip.MustParseAddrPort("10.0.85.2:45000")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	third := netip.MustParseAddrPort("9.9.9.9:443")

	for i := 0; i < 8; i++ {
		dev.Outbound <- udpDatagram(src, dst, []byte("hello-udp"))
	}

	call := d.next(t)
	for i := 0; i < 8; i++ {
		mb, err := call.link.Reader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer %d: %v", i, err)
		}
		if mb.String() != "hello-udp" {
			t.Fatalf("packet %d payload %q", i, mb.String())
		}
		buf.ReleaseMulti(mb)
	}

	// Full-cone reply from a different remote must still reach the TUN device.
	b := buf.FromBytes([]byte("reply-from-third"))
	dest := toDestination(2, third)
	b.UDP = &dest
	if err := call.link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("WriteMultiBuffer: %v", err)
	}
	p := recvPacket(t, dev)
	if p.proto != 17 || p.src != third || p.dst != src || string(p.payload) != "reply-from-third" {
		t.Fatalf("unexpected reply packet %+v payload=%q", p, p.payload)
	}
	close(d.hold)
}

func BenchmarkUDPSessionsContinuationLazy(b *testing.B) {
	d := newFakeDispatcher()
	f := newForwarder(context.Background(), d)
	src := netip.MustParseAddrPort("10.0.85.2:49000")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	flow := Flow{Source: src, Destination: dst}
	payload := make([]byte, 1200)

	detach := func() (replyFunc, error) {
		return func([]byte, netip.AddrPort) error { return nil }, nil
	}

	// Prime the session with 1 packet so subsequent packets hit the continuation fast path.
	f.udp.handlePacketLazy(flow, payload, detach)
	call := <-d.ready
	mb, err := call.link.Reader.ReadMultiBuffer()
	if err != nil {
		b.Fatal(err)
	}
	buf.ReleaseMulti(mb)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f.udp.handlePacketLazy(flow, payload, detach)
		mb, err := call.link.Reader.ReadMultiBuffer()
		if err != nil {
			b.Fatal(err)
		}
		buf.ReleaseMulti(mb)
	}
	b.StopTimer()
	close(d.hold)
	f.udp.finished(src)
}

func BenchmarkNewUDPSessionQueueIdle(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		q := newUDPPacketQueue()
		q.close()
	}
}
