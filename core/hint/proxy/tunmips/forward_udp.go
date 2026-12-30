// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"context"
	"io"
	stdnet "net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/stats"
)

// udpQueue bounds datagrams waiting for the outbound per session. Beyond it
// datagrams are dropped, as xray's tun inbound does.
const udpQueue = 1024

type replyFunc = func(payload []byte, from netip.AddrPort) error

type udpPacket struct {
	buf  *buf.Buffer
	data []byte
	dest netip.AddrPort
}

func (p *udpPacket) payloadLen() int {
	if p.buf != nil {
		return int(p.buf.Len())
	}
	return len(p.data)
}

func (p *udpPacket) release() {
	if p.buf != nil {
		p.buf.Release()
		p.buf = nil
	}
}

// udpPacketQueue is a bounded dynamic ring queue (capped at udpQueue) that
// avoids allocating 1024 fixed channel slots (~57 KiB) per idle UDP flow while
// preserving single-datagram-per-ReadMultiBuffer semantics.
type udpPacketQueue struct {
	mu     sync.Mutex
	notify chan struct{}
	buf    []udpPacket
	head   int
	count  int
	closed bool
}

func newUDPPacketQueue() *udpPacketQueue {
	return &udpPacketQueue{
		notify: make(chan struct{}, 1),
	}
}

func (q *udpPacketQueue) push(pkt udpPacket) bool {
	q.mu.Lock()
	if q.closed || q.count >= udpQueue {
		q.mu.Unlock()
		pkt.release()
		return false
	}
	if q.count == len(q.buf) {
		nextCap := len(q.buf) * 2
		if nextCap < 4 {
			nextCap = 4
		}
		if nextCap > udpQueue {
			nextCap = udpQueue
		}
		next := make([]udpPacket, nextCap)
		if q.count > 0 {
			n := copy(next, q.buf[q.head:])
			if n < q.count {
				copy(next[n:], q.buf[:q.count-n])
			}
		}
		q.buf = next
		q.head = 0
	}
	idx := q.head + q.count
	if idx >= len(q.buf) {
		idx -= len(q.buf)
	}
	q.buf[idx] = pkt
	q.count++
	select {
	case q.notify <- struct{}{}:
	default:
	}
	q.mu.Unlock()
	return true
}

func (q *udpPacketQueue) pop() (udpPacket, bool) {
	for {
		q.mu.Lock()
		if q.count > 0 {
			pkt := q.buf[q.head]
			q.buf[q.head] = udpPacket{}
			q.head++
			if q.head == len(q.buf) {
				q.head = 0
			}
			q.count--
			if q.count == 0 {
				q.head = 0
				if len(q.buf) > 64 {
					q.buf = nil
				}
			}
			q.mu.Unlock()
			return pkt, true
		}
		if q.closed {
			q.mu.Unlock()
			return udpPacket{}, false
		}
		q.mu.Unlock()
		<-q.notify
	}
}

func (q *udpPacketQueue) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	for i := 0; i < q.count; i++ {
		idx := q.head + i
		if idx >= len(q.buf) {
			idx -= len(q.buf)
		}
		q.buf[idx].release()
		q.buf[idx] = udpPacket{}
	}
	q.buf = nil
	q.head = 0
	q.count = 0
	close(q.notify)
	q.mu.Unlock()
}

// udpSessions keys sessions by the application's source address only, so
// datagrams from one socket to any number of remotes share one outbound
// session and replies from any remote find their way back: full-cone NAT.
type udpSessions struct {
	f  *forwarder
	mu sync.RWMutex
	m  map[netip.AddrPort]*udpConn
}

func newUDPSessions(f *forwarder) *udpSessions {
	return &udpSessions{f: f, m: make(map[netip.AddrPort]*udpConn)}
}

// handlePacket is the stack's UDP callback; it must not block. payload is
// only valid during the call, so it is copied directly into a pooled buffer.
func (u *udpSessions) handlePacket(flow Flow, payload []byte, reply replyFunc) {
	u.handlePacketLazy(flow, payload, func() (replyFunc, error) { return reply, nil })
}

func (u *udpSessions) handlePacketLazy(flow Flow, payload []byte, detachReply func() (replyFunc, error)) {
	if u.f.dns != nil && u.f.dns.matches(flow.Destination) {
		reply, err := detachReply()
		if err != nil {
			return
		}
		u.f.dns.handleUDP(flow, payload, reply)
		return
	}
	pkt := udpPacket{dest: flow.Destination}
	if len(payload) <= buf.Size {
		b := buf.New()
		_, _ = b.Write(payload)
		pkt.buf = b
	} else {
		pkt.data = append([]byte(nil), payload...)
	}

	// Fast path for existing sessions: enqueue without detaching a new responder.
	u.mu.RLock()
	if conn, ok := u.m[flow.Source]; ok {
		conn.enqueue(pkt)
		u.mu.RUnlock()
		return
	}
	u.mu.RUnlock()

	u.mu.Lock()
	conn, ok := u.m[flow.Source]
	if !ok {
		reply, err := detachReply()
		if err != nil {
			u.mu.Unlock()
			pkt.release()
			return
		}
		conn = &udpConn{sessions: u, src: flow.Source, first: flow.Destination, reply: reply, queue: newUDPPacketQueue()}
		u.m[flow.Source] = conn
		go u.run(conn)
	}
	conn.enqueue(pkt)
	u.mu.Unlock()
}

func (c *udpConn) enqueue(pkt udpPacket) {
	n := pkt.payloadLen()
	dest := pkt.dest
	if !c.queue.push(pkt) {
		errors.LogDebug(context.Background(), "tun-mips: drop udp ", n, " bytes to ", dest, ": queue full")
	}
}

func (u *udpSessions) run(conn *udpConn) {
	defer conn.Close()
	u.f.dispatch(conn, net.Network_UDP, Flow{Source: conn.src, Destination: conn.first})
}

func (u *udpSessions) finished(src netip.AddrPort) {
	var closed *udpPacketQueue
	u.mu.Lock()
	if conn, ok := u.m[src]; ok {
		delete(u.m, src)
		closed = conn.queue
	}
	u.mu.Unlock()
	if closed != nil {
		closed.close()
	}
}

// udpConn presents one application socket's datagrams to the dispatcher as
// a packet connection. Each buffer read carries its destination in
// buf.Buffer.UDP; each buffer written carries the remote it came from,
// which becomes the source address of the datagram sent back.
type udpConn struct {
	sessions *udpSessions
	src      netip.AddrPort
	first    netip.AddrPort
	reply    replyFunc
	queue    *udpPacketQueue
	// uplink and downlink, when set, receive the byte counts the inbound
	// statistics want; see forwarder.dispatch.
	uplink, downlink stats.Counter

	lastDestAP  netip.AddrPort
	lastDestPtr *net.Destination
}

func (c *udpConn) cachedDestination(ap netip.AddrPort) *net.Destination {
	if c.lastDestPtr != nil && c.lastDestAP == ap {
		return c.lastDestPtr
	}
	d := toDestination(net.Network_UDP, ap)
	c.lastDestAP = ap
	c.lastDestPtr = &d
	return &d
}

func (c *udpConn) count(counter stats.Counter, n int) {
	if counter != nil {
		counter.Add(int64(n))
	}
}

func (c *udpConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	p, ok := c.queue.pop()
	if !ok {
		return nil, io.EOF
	}
	destPtr := c.cachedDestination(p.dest)
	if p.buf != nil {
		b := p.buf
		n := int(b.Len())
		b.UDP = destPtr
		c.count(c.uplink, n)
		return buf.MultiBuffer{b}, nil
	}
	var mb buf.MultiBuffer
	rem := p.data
	if len(rem) == 0 {
		b := buf.New()
		b.UDP = destPtr
		return buf.MultiBuffer{b}, nil
	}
	for len(rem) > 0 {
		b := buf.New()
		chunk := rem
		if len(chunk) > buf.Size {
			chunk = chunk[:buf.Size]
		}
		_, _ = b.Write(chunk)
		b.UDP = destPtr
		mb = append(mb, b)
		rem = rem[len(chunk):]
	}
	c.count(c.uplink, len(p.data))
	return mb, nil
}

func (c *udpConn) Read(p []byte) (int, error) {
	pkt, ok := c.queue.pop()
	if !ok {
		return 0, io.EOF
	}
	if pkt.buf != nil {
		defer pkt.buf.Release()
		if len(p) < int(pkt.buf.Len()) {
			return 0, io.ErrShortBuffer
		}
		c.count(c.uplink, int(pkt.buf.Len()))
		return copy(p, pkt.buf.Bytes()), nil
	}
	if len(p) < len(pkt.data) {
		return 0, io.ErrShortBuffer
	}
	c.count(c.uplink, len(pkt.data))
	return copy(p, pkt.data), nil
}

func (c *udpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		from := c.first
		if b.UDP != nil {
			if ap, ok := toAddrPort(*b.UDP); ok {
				from = ap
			} else {
				errors.LogError(context.Background(), "tun-mips: impossible domain packet ", b.UDP, ", replying from ", from)
			}
		}
		if err := c.reply(b.Bytes(), from); err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		c.count(c.downlink, int(b.Len()))
		b.Release()
	}
	return nil
}

func (c *udpConn) Write(p []byte) (int, error) {
	if err := c.reply(p, c.first); err != nil {
		return 0, err
	}
	c.count(c.downlink, len(p))
	return len(p), nil
}

func (c *udpConn) Close() error {
	c.sessions.finished(c.src)
	return nil
}

func (c *udpConn) LocalAddr() net.Addr              { return stdnet.UDPAddrFromAddrPort(c.first) }
func (c *udpConn) RemoteAddr() net.Addr             { return stdnet.UDPAddrFromAddrPort(c.src) }
func (c *udpConn) SetDeadline(time.Time) error      { return nil }
func (c *udpConn) SetReadDeadline(time.Time) error  { return nil }
func (c *udpConn) SetWriteDeadline(time.Time) error { return nil }
