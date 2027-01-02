// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"context"
	"encoding/binary"
	"io"
	stdnet "net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/common/errors"
)

const (
	dnsPort       = 53
	dnsTimeout    = 10 * time.Second
	dnsUDPIdle    = 10 * time.Second
	dnsMaxMessage = 4096
	// dnsMaxSessions bounds the UDP sessions and, separately, the TCP
	// relays. Every process on the host can create flows at will; beyond
	// this the hijack answers nothing new until sessions expire, which
	// costs the attacker's own resolution and nothing else.
	dnsMaxSessions = 4096
	// dnsLocalRefresh is how long the snapshot of the host's addresses is
	// trusted before it is taken again.
	dnsLocalRefresh = 10 * time.Second
)

type dnsPendingQuery struct {
	flow     Flow
	reply    replyFunc
	origID   uint16
	deadline int64
}

var dnsRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, dnsMaxMessage)
		return &b
	},
}

// dnsHijack answers every port-53 flow whose destination is not an address
// of this host by relaying it to the core's own DNS module instead of
// routing it. The application keeps talking to the resolver it chose;
// replies are sourced from that resolver's address.
type dnsHijack struct {
	target string
	// local is the host's own addresses; localAt is when it was taken.
	local   atomic.Pointer[map[netip.Addr]struct{}]
	localAt atomic.Int64

	mu          sync.Mutex
	closed      bool
	muxConn     stdnet.Conn
	nextID      uint16
	pending     map[uint16]dnsPendingQuery
	expireTimer *time.Timer
	sessions    map[Flow]*dnsUDPSession
	tcpLive     int
}

func newDNSHijack(target string) *dnsHijack {
	h := &dnsHijack{
		target:   target,
		pending:  make(map[uint16]dnsPendingQuery),
		sessions: make(map[Flow]*dnsUDPSession),
	}
	h.refreshLocal()
	return h
}

// refreshLocal snapshots the host's addresses: a query to one of them (the
// core's own listener on 127.2.0.17, a LAN resolver on this box) never
// enters the TUN in the first place, and if it somehow does it is not
// ours to redirect. Addresses come and go with DHCP, so the snapshot is
// retaken every dnsLocalRefresh asynchronously off the packet pump.
func (h *dnsHijack) refreshLocal() {
	local := make(map[netip.Addr]struct{})
	if addrs, err := stdnet.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*stdnet.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					local[ip.Unmap()] = struct{}{}
				}
			}
		}
	}
	h.local.Store(&local)
	h.localAt.Store(time.Now().UnixNano())
}

// matches reports whether a flow is a DNS query this hijack should answer.
func (h *dnsHijack) matches(dest netip.AddrPort) bool {
	if dest.Port() != dnsPort {
		return false
	}
	addr := dest.Addr().Unmap()
	if addr.IsLoopback() {
		return false
	}
	now := time.Now().UnixNano()
	if prev := h.localAt.Load(); now-prev > int64(dnsLocalRefresh) {
		if h.localAt.CompareAndSwap(prev, now) {
			go h.refreshLocal()
		}
	}
	_, local := (*h.local.Load())[addr]
	return !local
}

// handleTCP relays one TCP DNS stream to the module.
func (h *dnsHijack) handleTCP(flow Flow, conn stdnet.Conn) {
	defer conn.Close()
	h.mu.Lock()
	if h.tcpLive >= dnsMaxSessions {
		h.mu.Unlock()
		return
	}
	h.tcpLive++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.tcpLive--
		h.mu.Unlock()
	}()
	// A stream nobody writes to is not kept open: the client has one
	// timeout to send a query, and the whole relay one to finish.
	conn.SetDeadline(time.Now().Add(2 * dnsTimeout))
	up, err := stdnet.DialTimeout("tcp", h.target, dnsTimeout)
	if err != nil {
		errors.LogWarning(context.Background(), "tun-mips: dns ", flow.Destination, " -> ", h.target, ": ", err)
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	relay := func(dst, src stdnet.Conn) {
		io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go relay(up, conn)
	go relay(conn, up)
	<-done
	// Give the other direction a moment to drain the final answer.
	select {
	case <-done:
	case <-time.After(dnsTimeout):
	}
}

func isStandardDNSQuery(payload []byte) bool {
	return len(payload) >= 12 && payload[2]&0x80 == 0 && binary.BigEndian.Uint16(payload[4:6]) >= 1
}

func (h *dnsHijack) armExpireLocked(delay time.Duration) {
	if h.closed || len(h.pending) == 0 {
		return
	}
	if delay < 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	if h.expireTimer == nil {
		h.expireTimer = time.AfterFunc(delay, h.sweepExpired)
	}
}

func (h *dnsHijack) sweepExpired() {
	h.mu.Lock()
	h.expireTimer = nil
	if h.closed || len(h.pending) == 0 {
		h.mu.Unlock()
		return
	}
	now := time.Now().UnixNano()
	var nextDeadline int64
	for id, ent := range h.pending {
		if now >= ent.deadline {
			delete(h.pending, id)
			continue
		}
		if nextDeadline == 0 || ent.deadline < nextDeadline {
			nextDeadline = ent.deadline
		}
	}
	if nextDeadline > 0 {
		h.armExpireLocked(time.Duration(nextDeadline - now))
	}
	h.mu.Unlock()
}

func (h *dnsHijack) readMuxReplies(conn stdnet.Conn) {
	buf := make([]byte, dnsMaxMessage)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			h.mu.Lock()
			if h.muxConn == conn {
				h.muxConn = nil
			}
			h.mu.Unlock()
			_ = conn.Close()
			return
		}
		if n < 2 {
			continue
		}
		mappedID := binary.BigEndian.Uint16(buf[:2])
		h.mu.Lock()
		ent, ok := h.pending[mappedID]
		if ok {
			delete(h.pending, mappedID)
		}
		h.mu.Unlock()
		if !ok {
			continue
		}
		binary.BigEndian.PutUint16(buf[:2], ent.origID)
		_ = ent.reply(buf[:n], ent.flow.Destination)
	}
}

// handleUDP forwards one datagram; the reply comes back through reply with
// the queried resolver as its source. Standard DNS queries are multiplexed
// over one shared UDP socket using TXID remapping so entries clear immediately
// on reply without lingering goroutines or per-query FDs.
func (h *dnsHijack) handleUDP(flow Flow, payload []byte, reply replyFunc) {
	if isStandardDNSQuery(payload) {
		h.handleUDPMux(flow, payload, reply)
		return
	}
	h.handleUDPLegacy(flow, payload, reply)
}

func (h *dnsHijack) handleUDPMux(flow Flow, payload []byte, reply replyFunc) {
	clamped := clampUDPSize(payload)
	if len(clamped) < 12 || len(clamped) > dnsMaxMessage {
		h.handleUDPLegacy(flow, payload, reply)
		return
	}
	origID := binary.BigEndian.Uint16(clamped[:2])
	now := time.Now().UnixNano()

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	if h.muxConn == nil {
		up, err := stdnet.Dial("udp", h.target)
		if err != nil {
			h.mu.Unlock()
			errors.LogWarning(context.Background(), "tun-mips: dns ", flow.Destination, " -> ", h.target, ": ", err)
			return
		}
		h.muxConn = up
		go h.readMuxReplies(up)
	}
	if len(h.pending) >= dnsMaxSessions {
		for id, ent := range h.pending {
			if now >= ent.deadline {
				delete(h.pending, id)
			}
		}
		if len(h.pending) >= dnsMaxSessions {
			h.mu.Unlock()
			errors.LogDebug(context.Background(), "tun-mips: dns session limit reached, dropping query from ", flow.Source)
			return
		}
	}
	var mappedID uint16
	allocated := false
	for tries := 0; tries < 65536; tries++ {
		h.nextID++
		if _, exists := h.pending[h.nextID]; !exists {
			mappedID = h.nextID
			allocated = true
			break
		}
	}
	if !allocated {
		h.mu.Unlock()
		return
	}
	h.pending[mappedID] = dnsPendingQuery{
		flow:     flow,
		reply:    reply,
		origID:   origID,
		deadline: now + int64(dnsTimeout),
	}
	h.armExpireLocked(dnsTimeout)
	conn := h.muxConn
	h.mu.Unlock()

	bp := dnsRelayBufPool.Get().(*[]byte)
	buf := (*bp)[:len(clamped)]
	copy(buf, clamped)
	binary.BigEndian.PutUint16(buf[:2], mappedID)
	_, err := conn.Write(buf)
	dnsRelayBufPool.Put(bp)
	if err != nil {
		h.mu.Lock()
		delete(h.pending, mappedID)
		h.mu.Unlock()
		errors.LogDebug(context.Background(), "tun-mips: dns write to ", h.target, ": ", err)
	}
}

func (h *dnsHijack) handleUDPLegacy(flow Flow, payload []byte, reply replyFunc) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	s, ok := h.sessions[flow]
	if !ok {
		if len(h.sessions) >= dnsMaxSessions {
			h.mu.Unlock()
			errors.LogDebug(context.Background(), "tun-mips: dns session limit reached, dropping query from ", flow.Source)
			return
		}
		up, err := stdnet.Dial("udp", h.target)
		if err != nil {
			h.mu.Unlock()
			errors.LogWarning(context.Background(), "tun-mips: dns ", flow.Destination, " -> ", h.target, ": ", err)
			return
		}
		s = &dnsUDPSession{flow: flow, conn: up, reply: reply, last: time.Now()}
		h.sessions[flow] = s
		go h.readReplies(s)
	} else {
		s.touch()
	}
	h.mu.Unlock()

	if _, err := s.conn.Write(clampUDPSize(payload)); err != nil {
		errors.LogDebug(context.Background(), "tun-mips: dns write to ", h.target, ": ", err)
	}
}

// clampUDPSize caps the EDNS buffer size a query advertises at
// dnsMaxMessage. The reply is read into a buffer of that size; a larger
// answer would arrive truncated without the TC bit and the client would
// wait out its timeout on a broken message, whereas an answer the module
// truncates at the advertised size carries TC and the client retries over
// TCP. Queries without EDNS, or within the cap, pass through untouched.
func clampUDPSize(payload []byte) []byte {
	if len(payload) < 12 {
		return payload
	}
	arCount := binary.BigEndian.Uint16(payload[10:12])
	if arCount == 0 {
		return payload
	}
	// Fast path for standard 1-question EDNS0 queries: walk past QNAME + QTYPE + QCLASS
	// and inspect the OPT pseudo-RR's UDP payload size field (CLASS at offset +3..+5)
	// before paying for a full dns.Msg.Unpack.
	if arCount == 1 &&
		binary.BigEndian.Uint16(payload[4:6]) == 1 &&
		binary.BigEndian.Uint16(payload[6:8]) == 0 &&
		binary.BigEndian.Uint16(payload[8:10]) == 0 {
		off := 12
		validName := false
		for off < len(payload) {
			labelLen := int(payload[off])
			off++
			if labelLen == 0 {
				validName = true
				break
			}
			if labelLen&0xc0 != 0 || off+labelLen > len(payload) {
				break
			}
			off += labelLen
		}
		if validName && off+4+11 <= len(payload) {
			off += 4 // skip QTYPE + QCLASS
			if payload[off] == 0 && binary.BigEndian.Uint16(payload[off+1:off+3]) == dns.TypeOPT {
				if binary.BigEndian.Uint16(payload[off+3:off+5]) <= dnsMaxMessage {
					return payload
				}
			}
		}
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(payload); err != nil {
		return payload
	}
	opt := msg.IsEdns0()
	if opt == nil || opt.UDPSize() <= dnsMaxMessage {
		return payload
	}
	opt.SetUDPSize(dnsMaxMessage)
	packed, err := msg.Pack()
	if err != nil {
		return payload
	}
	return packed
}

func (h *dnsHijack) readReplies(s *dnsUDPSession) {
	defer func() {
		h.mu.Lock()
		if h.sessions[s.flow] == s {
			delete(h.sessions, s.flow)
		}
		h.mu.Unlock()
		s.conn.Close()
	}()
	buf := make([]byte, dnsMaxMessage)
	for {
		s.conn.SetReadDeadline(s.deadline())
		n, err := s.conn.Read(buf)
		if err != nil {
			return
		}
		if err := s.reply(buf[:n], s.flow.Destination); err != nil {
			return
		}
	}
}

func (h *dnsHijack) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.expireTimer != nil {
		h.expireTimer.Stop()
		h.expireTimer = nil
	}
	if h.muxConn != nil {
		_ = h.muxConn.Close()
		h.muxConn = nil
	}
	clear(h.pending)
	for flow, s := range h.sessions {
		s.conn.Close()
		delete(h.sessions, flow)
	}
}

type dnsUDPSession struct {
	flow  Flow
	conn  stdnet.Conn
	reply replyFunc

	mu   sync.Mutex
	last time.Time
}

func (s *dnsUDPSession) touch() {
	s.mu.Lock()
	s.last = time.Now()
	s.mu.Unlock()
}

func (s *dnsUDPSession) deadline() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Add(dnsUDPIdle)
}
