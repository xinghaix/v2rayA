package dns

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ProxyAddrResolver is a function type that resolves a proxy tag to a
// SOCKS5/HTTP proxy address. This allows external code (e.g., v2rayA's
// process manager) to provide the proxy address lookup logic.
// Returns the proxy address (e.g., "127.0.0.1:1080") or empty string
// if the tag is unknown.
type ProxyAddrResolver func(proxyTag string) string

// SetProxyAddrResolver sets the proxy address resolver function.
// This is used by exchangeViaProxy to determine how to route DNS
// queries through a specific proxy channel.
func (m *UpstreamManager) SetProxyAddrResolver(resolver ProxyAddrResolver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyAddrResolver = resolver
}

// SetDispatcher sets the xray-core routing dispatcher for internal routing.
// When set, proxy-tagged upstreams use xray-core's internal routing
// instead of external SOCKS5 proxy (like xray-core's traditional DNS module).
func (m *UpstreamManager) SetDispatcher(d RouteDispatcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dispatcher = d
}

func shouldAttachECS(clientIP net.IP) bool {
	if clientIP == nil ||
		!clientIP.IsGlobalUnicast() ||
		clientIP.IsPrivate() ||
		clientIP.IsLoopback() ||
		clientIP.IsLinkLocalUnicast() {
		return false
	}
	if ipv4 := clientIP.To4(); ipv4 != nil {
		// Exclude RFC 6598 CGNAT (100.64.0.0/10, e.g. Tailscale) and RFC 2544 / FakeIP (198.18.0.0/15).
		if ipv4[0] == 100 && ipv4[1]&0xC0 == 64 {
			return false
		}
		if ipv4[0] == 198 && (ipv4[1] == 18 || ipv4[1] == 19) {
			return false
		}
	}
	return true
}

// shouldSendUpstreamECS reports whether client ECS may be sent to upstream.
// Proxied upstreams must never receive the client's real public IP (such as a
// LAN IPv6 GUA), which leaks user location and causes CDNs to return domestic
// edges for proxied traffic.
func shouldSendUpstreamECS(upstream *UpstreamInstance, clientIP net.IP) bool {
	if upstream == nil {
		return false
	}
	return isDirectProxyTag(upstream.ProxyTag) && shouldAttachECS(clientIP)
}

// Exchange sends a DNS query to the specified upstream server via UDP or TCP
// and returns the parsed response. This is a concrete implementation of the
// upstream query mechanism.
//
// The method:
//  1. Constructs a dns.Msg from the DnsQuery.
//  2. Adds EDNS0 Client Subnet (ECS) option if client IP is available.
//  3. Sets the DNSSEC OK (DO) bit for DNSSEC-aware upstreams.
//  4. Selects the transport protocol (udp/tcp) from the upstream config.
//  5. If xray-core dispatcher is available, ALWAYS uses it to prevent DNS loop:
//     - Without dispatcher: direct UDP/TCP query hits iptables --dport 53 redirect
//     → gets sent back to DNS module → infinite loop
//     - With dispatcher: xray outbound has sockopt.mark=0x80, iptables sees the
//     0x80 mark and skips redirect (TP_OUT/DNS_MARK chains RETURN on 0x80/0x80)
//  6. If the upstream has a non-empty, non-"direct" ProxyTag without dispatcher,
//     routes through external SOCKS5 proxy.
//  7. Otherwise, sends directly via UDP/TCP.
//  8. Sends the query and measures round-trip time.
//  9. If UDP response is truncated, automatically falls back to TCP.
//  10. On failure, retries once after a short delay.
//  11. Wraps the response into DnsResponse.
func (m *UpstreamManager) getDispatcher() RouteDispatcher {
	m.mu.RLock()
	d := m.dispatcher
	m.mu.RUnlock()
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if ctx == nil {
		time.Sleep(d)
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func deadlineFromContext(ctx context.Context, maxTimeout time.Duration) time.Time {
	dl := time.Now().Add(maxTimeout)
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			return ctxDL
		}
	}
	return dl
}

const dnsStreamPoolBufSize = 4096

var dnsStreamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, dnsStreamPoolBufSize)
		return &b
	},
}

// packLengthPrefixedDNS packs msg into a 2-byte length-prefixed TCP DNS frame.
// When the wire size fits inside the pooled buffer (the common case), zero
// heap allocations are performed; caller must pass the returned pool handle to
// putStreamBuf after the frame is no longer used.
func packLengthPrefixedDNS(msg *dns.Msg) (frame []byte, poolBuf *[]byte, err error) {
	bp := dnsStreamBufPool.Get().(*[]byte)
	buf := *bp
	packed, err := msg.PackBuffer(buf[2:])
	if err != nil {
		dnsStreamBufPool.Put(bp)
		return nil, nil, err
	}
	if len(packed) > 0 && len(packed) <= len(buf)-2 && &packed[0] == &buf[2] {
		buf[0] = byte(len(packed) >> 8)
		buf[1] = byte(len(packed))
		return buf[:2+len(packed)], bp, nil
	}
	dnsStreamBufPool.Put(bp)
	out := make([]byte, 2+len(packed))
	out[0] = byte(len(packed) >> 8)
	out[1] = byte(len(packed))
	copy(out[2:], packed)
	return out, nil, nil
}

func putStreamBuf(bp *[]byte) {
	if bp == nil || len(*bp) != dnsStreamPoolBufSize {
		return
	}
	dnsStreamBufPool.Put(bp)
}

// writeReadStreamDNS writes a length-prefixed DNS frame over conn and reads
// back the matching response. If the response ID does not match msgID or ctx
// is cancelled, an error is returned so the caller closes the connection rather
// than returning it to the idle pool.
func writeReadStreamDNS(ctx context.Context, conn net.Conn, frame []byte, msgID uint16) (*dns.Msg, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		defer stopCancel()
	}

	dl := deadlineFromContext(ctx, 5*time.Second)
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	if respLen <= 0 || respLen > dns.MaxMsgSize {
		return nil, fmt.Errorf("dns invalid response length: %d", respLen)
	}

	var (
		respData []byte
		respPool *[]byte
	)
	if respLen <= dnsStreamPoolBufSize {
		respPool = dnsStreamBufPool.Get().(*[]byte)
		respData = (*respPool)[:respLen]
	} else {
		respData = make([]byte, respLen)
	}
	if _, err := io.ReadFull(conn, respData); err != nil {
		putStreamBuf(respPool)
		return nil, err
	}

	dnsResp := new(dns.Msg)
	err := dnsResp.Unpack(respData)
	putStreamBuf(respPool)
	if err != nil {
		return nil, fmt.Errorf("dns unpack: %w", err)
	}
	if dnsResp.Id != msgID {
		return nil, fmt.Errorf("dns transaction id mismatch: got %d, want %d", dnsResp.Id, msgID)
	}
	return dnsResp, nil
}

func (m *UpstreamManager) exchangePooledStream(
	ctx context.Context,
	upstream *UpstreamInstance,
	target string,
	isTLS bool,
	msg *dns.Msg,
	dial dialFunc,
) (*dns.Msg, time.Duration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if msg.Id == 0 {
		msg.Id = dns.Id()
	}
	frame, framePool, err := packLengthPrefixedDNS(msg)
	if err != nil {
		return nil, 0, fmt.Errorf("dns pack: %w", err)
	}
	defer putStreamBuf(framePool)

	if err := upstream.acquireStreamSlot(ctx); err != nil {
		return nil, 0, err
	}
	defer upstream.releaseStreamSlot()

	if pooled := upstream.popIdleConn(target); pooled != nil {
		start := time.Now()
		resp, err := writeReadStreamDNS(ctx, pooled, frame, msg.Id)
		if err == nil && ctx.Err() == nil {
			upstream.putIdleConn(target, pooled)
			return resp, time.Since(start), nil
		}
		_ = pooled.Close()
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
	}

	start := time.Now()
	conn, err := dial(ctx, target)
	if err != nil {
		return nil, 0, err
	}
	if isTLS {
		serverName := upstream.ServerName
		if serverName == "" {
			serverName, _, _ = net.SplitHostPort(upstream.Addr)
		}
		conn, err = tlsOverWithSession(ctx, conn, serverName, upstream.getTLSSessionCache())
		if err != nil {
			return nil, 0, err
		}
	}

	resp, err := writeReadStreamDNS(ctx, conn, frame, msg.Id)
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	rtt := time.Since(start)
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, 0, ctx.Err()
	}
	upstream.putIdleConn(target, conn)
	return resp, rtt, nil
}

func (m *UpstreamManager) Exchange(upstream *UpstreamInstance, query *DnsQuery) (*DnsResponse, error) {
	return m.ExchangeContext(context.Background(), upstream, query, 2)
}

// ExchangeContext sends a DNS query honoring ctx cancellation/deadline and at
// most maxAttempts tries on this single upstream.
func (m *UpstreamManager) ExchangeContext(ctx context.Context, upstream *UpstreamInstance, query *DnsQuery, maxAttempts int) (*DnsResponse, error) {
	if upstream == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	// Route through proxy if a proxy channel is specified — use dispatcher or SOCKS5.
	if upstream.ProxyTag != "" && upstream.ProxyTag != "direct" {
		if d := m.getDispatcher(); d != nil {
			return m.exchangeViaDispatcherContext(ctx, upstream, query, d, maxAttempts)
		}
		return m.exchangeViaProxyContext(ctx, upstream, query, maxAttempts)
	}

	return m.exchangeDirectContext(ctx, upstream, query, maxAttempts)
}

// exchangeDirect sends a DNS query directly via UDP/TCP/DoT/DoH with SO_MARK=0x80
// (or egress interface binding on macOS/Windows) set on the socket.
func (m *UpstreamManager) exchangeDirect(upstream *UpstreamInstance, query *DnsQuery) (*DnsResponse, error) {
	return m.exchangeDirectContext(context.Background(), upstream, query, 2)
}

func (m *UpstreamManager) exchangeDirectContext(parentCtx context.Context, upstream *UpstreamInstance, query *DnsQuery, maxAttempts int) (*DnsResponse, error) {
	if upstream == nil {
		return nil, nil
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(query.Name), uint16(query.QType))
	msg.RecursionDesired = true

	// IMPORTANT: SetEdns0 MUST be called BEFORE AddECSSubnet.
	msg.SetEdns0(4096, true)
	markOutgoing(msg)
	if shouldSendUpstreamECS(upstream, query.ClientIP) {
		builder := NewResponseBuilder()
		builder.AddECSSubnet(msg, query.ClientIP)
	}

	protocol := upstream.Protocol
	if protocol == "" {
		protocol = "udp"
	}

	if dnsDebugEnabled {
		dnsLogf("[dns upstream] exchange direct: %s %s → %s (%s)",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, protocol)
	}

	var client *dns.Client
	if protocol == "udp" {
		client = m.getClientForProtocol(upstream, "udp")
	}

	var resp *dns.Msg
	var rtt time.Duration
	var err error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctxErr := parentCtx.Err(); ctxErr != nil {
			err = ctxErr
			break
		}
		if protocol == "https" {
			resp, rtt, err = m.exchangeDoHContext(parentCtx, upstream, msg, directDial)
			if err != nil {
				if parentCtx.Err() == nil && (maxAttempts > 1 || dnsDebugEnabled) {
					log.Printf("[dns upstream] attempt %d error: %s %s → %s: %v", attempt+1,
						dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, err)
				}
				if attempt+1 < maxAttempts && !sleepWithContext(parentCtx, 100*time.Millisecond) {
					err = parentCtx.Err()
					break
				}
				continue
			}
			break
		}
		if attempt > 0 {
			log.Printf("[dns upstream] retry %d: %s %s → %s", attempt+1,
				dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr)
			if !sleepWithContext(parentCtx, 100*time.Millisecond) {
				err = parentCtx.Err()
				break
			}
		}

		ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
		target := upstream.Addr
		if !upstream.isIPLiteral {
			resolved, resolveErr := m.resolveDirectTarget(ctx, upstream.Addr)
			if resolveErr != nil {
				cancel()
				err = resolveErr
				if parentCtx.Err() == nil && (maxAttempts > 1 || dnsDebugEnabled) {
					log.Printf("[dns upstream] attempt %d bootstrap error: %s %s → %s: %v", attempt+1,
						dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, err)
				}
				continue
			}
			target = resolved
		}

		if protocol == "tcp" || protocol == "tcp-tls" || protocol == "tls" {
			resp, rtt, err = m.exchangePooledStream(ctx, upstream, target, protocol != "tcp", msg, directDial)
		} else {
			resp, rtt, err = client.ExchangeContext(ctx, msg, target)
		}
		cancel()

		if err != nil {
			if target != upstream.Addr && parentCtx.Err() == nil {
				failedIP, _, _ := net.SplitHostPort(target)
				m.invalidateBootstrap(upstream.Addr, failedIP)
			}
			if parentCtx.Err() == nil && (maxAttempts > 1 || dnsDebugEnabled) {
				log.Printf("[dns upstream] attempt %d error: %s %s → %s: %v", attempt+1,
					dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, err)
			}
			continue
		}

		// Handle UDP truncation → pooled TCP fallback.
		if resp != nil && resp.Truncated && protocol == "udp" {
			log.Printf("[dns upstream] truncated response, falling back to TCP: %s %s → %s",
				dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr)

			tcpCtx, tcpCancel := context.WithTimeout(parentCtx, 5*time.Second)
			resp, rtt, err = m.exchangePooledStream(tcpCtx, upstream, target, false, msg, directDial)
			tcpCancel()
			if err != nil {
				if parentCtx.Err() == nil && (maxAttempts > 1 || dnsDebugEnabled) {
					log.Printf("[dns upstream] TCP fallback error (attempt %d): %s %s → %s: %v", attempt+1,
						dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, err)
				}
				continue
			}
		}

		break
	}

	if err != nil {
		return nil, fmt.Errorf("dns upstream: exchange failed: %w", err)
	}

	if resp == nil {
		return nil, nil
	}

	if err := ValidateResponse(resp); err != nil {
		return nil, fmt.Errorf("dns upstream: invalid response: %w", err)
	}
	if err := ValidateQuestionMatch(resp, query.Name, query.QType); err != nil {
		return nil, fmt.Errorf("dns upstream: question mismatch: %w", err)
	}

	var ttl uint32
	if len(resp.Answer) > 0 {
		ttl = resp.Answer[0].Header().Ttl
		for _, rr := range resp.Answer[1:] {
			if rr.Header().Ttl < ttl {
				ttl = rr.Header().Ttl
			}
		}
	}

	dnsResp := &DnsResponse{
		Query:      *query,
		RawMsg:     resp,
		Rcode:      resp.Rcode,
		Answer:     resp.Answer,
		Authority:  resp.Ns,
		Additional: resp.Extra,
		TTL:        ttl,
		Upstream:   upstream.Addr,
		ProxyTag:   upstream.ProxyTag,
		RTT:        rtt,
		Cached:     false,
	}

	if dnsDebugEnabled {
		dnsLogf("[dns upstream] direct response: %s %s → %s (rcode=%d, rtt=%v, answers=%d)",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr,
			resp.Rcode, rtt, len(resp.Answer))
	}

	return dnsResp, nil
}

// exchangeViaProxy sends a DNS query through a proxy channel.
// It uses the configured ProxyAddrResolver to find the SOCKS5/HTTP proxy
// address for the given proxy tag, then sends the DNS query over TCP
// through that proxy.
//
// This is a simplified implementation that:
//  1. Resolves the proxy tag to a SOCKS5 proxy address.
//  2. Establishes a TCP connection through the SOCKS5 proxy.
//  3. Sends the DNS query over TCP (DNS over TCP is required for proxy).
//  4. Reads and parses the response.
//  5. Falls back to direct connection if no proxy address is available.
func (m *UpstreamManager) exchangeViaProxy(upstream *UpstreamInstance, query *DnsQuery) (*DnsResponse, error) {
	return m.exchangeViaProxyContext(context.Background(), upstream, query, 2)
}

func (m *UpstreamManager) exchangeViaProxyContext(parentCtx context.Context, upstream *UpstreamInstance, query *DnsQuery, maxAttempts int) (*DnsResponse, error) {
	if upstream == nil {
		return nil, nil
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	dnsLogf("[dns upstream] exchange via proxy: %s %s → %s (proxyTag=%s)",
		dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, upstream.ProxyTag)

	// Get the proxy address for the configured tag.
	proxyAddr := m.resolveProxyAddr(upstream.ProxyTag)
	if proxyAddr == "" {
		log.Printf("[dns upstream] no proxy address for tag %q, falling back to direct", upstream.ProxyTag)
		// Fallback: create a temporary upstream with ProxyTag="direct" and retry
		directUpstream := &UpstreamInstance{
			Addr:     upstream.Addr,
			Protocol: "tcp",
			ProxyTag: "direct",
			Client:   m.getClientForProtocol(upstream, "tcp"),
		}
		return m.ExchangeContext(parentCtx, directUpstream, query, maxAttempts)
	}

	// Build DNS query message.
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(query.Name), uint16(query.QType))
	msg.RecursionDesired = true

	// IMPORTANT: SetEdns0 MUST be called BEFORE AddECSSubnet.
	// SetEdns0 in miekg/dns v1.1.72 always appends a new OPT record without
	// checking if one already exists. Calling AddECSSubnet first then SetEdns0
	// would create TWO OPT records in the query, causing FORMERR.
	msg.SetEdns0(4096, true)
	markOutgoing(msg)
	if shouldSendUpstreamECS(upstream, query.ClientIP) {
		builder := NewResponseBuilder()
		builder.AddECSSubnet(msg, query.ClientIP)
	}

	// Exchange via SOCKS5 proxy (DNS over TCP).
	var (
		resp *dns.Msg
		rtt  time.Duration
		err  error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctxErr := parentCtx.Err(); ctxErr != nil {
			err = ctxErr
			break
		}
		if attempt > 0 && !sleepWithContext(parentCtx, 100*time.Millisecond) {
			err = parentCtx.Err()
			break
		}
		start := time.Now()
		resp, err = m.exchangeViaSocks5(proxyAddr, upstream.Addr, msg)
		rtt = time.Since(start)
		if err == nil {
			break
		}
		if parentCtx.Err() == nil && (maxAttempts > 1 || dnsDebugEnabled) {
			log.Printf("[dns upstream] proxy exchange error (attempt %d): %s %s → %s via %s: %v",
				attempt+1, dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, proxyAddr, err)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("dns upstream: proxy exchange failed: %w", err)
	}

	if resp == nil {
		log.Printf("[dns upstream] empty proxy response: %s %s → %s",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr)
		return nil, nil
	}

	// Validate response.
	if err := ValidateResponse(resp); err != nil {
		return nil, fmt.Errorf("dns upstream: invalid proxy response: %w", err)
	}
	if err := ValidateQuestionMatch(resp, query.Name, query.QType); err != nil {
		return nil, fmt.Errorf("dns upstream: proxy question mismatch: %w", err)
	}

	// Calculate TTL.
	var ttl uint32
	if len(resp.Answer) > 0 {
		ttl = resp.Answer[0].Header().Ttl
		for _, rr := range resp.Answer[1:] {
			if rr.Header().Ttl < ttl {
				ttl = rr.Header().Ttl
			}
		}
	}

	dnsResp := &DnsResponse{
		Query:      *query,
		RawMsg:     resp,
		Rcode:      resp.Rcode,
		Answer:     resp.Answer,
		Authority:  resp.Ns,
		Additional: resp.Extra,
		TTL:        ttl,
		Upstream:   upstream.Addr,
		ProxyTag:   upstream.ProxyTag,
		RTT:        rtt,
		Cached:     false,
	}

	dnsLogf("[dns upstream] proxy response: %s %s → %s via %s (rcode=%d, rtt=%v, answers=%d)",
		dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, proxyAddr,
		resp.Rcode, rtt, len(resp.Answer))

	return dnsResp, nil
}

// exchangeViaSocks5 sends a DNS query through a SOCKS5 proxy using TCP.
// It implements the SOCKS5 protocol to establish a connection through
// the proxy, then sends the DNS query over TCP.
func (m *UpstreamManager) exchangeViaSocks5(proxyAddr, targetAddr string, msg *dns.Msg) (*dns.Msg, error) {
	// Establish TCP connection to the SOCKS5 proxy.
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial: %w", err)
	}
	defer conn.Close()

	// SOCKS5 handshake: send greeting (no auth)
	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	if err != nil {
		return nil, fmt.Errorf("socks5 greeting: %w", err)
	}

	// Read server response
	buf := make([]byte, 2)
	if _, err := conn.Read(buf); err != nil {
		return nil, fmt.Errorf("socks5 greeting response: %w", err)
	}
	if buf[0] != 0x05 {
		return nil, fmt.Errorf("socks5: invalid version: %d", buf[0])
	}

	// Parse target host and port for SOCKS5 request.
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = targetAddr
		portStr = "53"
	}
	port := 53
	if p, err := net.LookupPort("tcp", portStr); err == nil {
		port = p
	}

	// Build SOCKS5 connect request (ATYP: 0x01 for IPv4, 0x03 for domain)
	var req []byte
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			// IPv4
			req = []byte{0x05, 0x01, 0x00, 0x01}
			req = append(req, ip4...)
		} else {
			// IPv6
			req = []byte{0x05, 0x01, 0x00, 0x04}
			req = append(req, ip.To16()...)
		}
	} else {
		// Domain name
		req = []byte{0x05, 0x01, 0x00, 0x03}
		req = append(req, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("socks5 connect request: %w", err)
	}

	// Read SOCKS5 response
	respBuf := make([]byte, 256)
	n, err := conn.Read(respBuf)
	if err != nil {
		return nil, fmt.Errorf("socks5 connect response: %w", err)
	}
	if n < 2 || respBuf[0] != 0x05 || respBuf[1] != 0x00 {
		return nil, fmt.Errorf("socks5 connect failed: version=%d status=%d", respBuf[0], respBuf[1])
	}

	// DNS over TCP: prepend length prefix.
	packed, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("dns pack: %w", err)
	}

	tcpMsg := make([]byte, 2+len(packed))
	tcpMsg[0] = byte(len(packed) >> 8)
	tcpMsg[1] = byte(len(packed))
	copy(tcpMsg[2:], packed)

	// Send DNS query.
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(tcpMsg); err != nil {
		return nil, fmt.Errorf("dns write via socks5: %w", err)
	}

	// Read DNS response (TCP length-prefixed).
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	// Read the 2-byte length prefix.
	if _, err := io.ReadFull(conn, tcpMsg[:2]); err != nil {
		return nil, fmt.Errorf("dns read length via socks5: %w", err)
	}
	respLen := int(tcpMsg[0])<<8 | int(tcpMsg[1])
	if respLen < 0 || respLen > 65535 {
		return nil, fmt.Errorf("dns invalid response length: %d", respLen)
	}

	// Read the full DNS response.
	respData := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respData); err != nil {
		return nil, fmt.Errorf("dns read data via socks5: %w", err)
	}

	// Unpack the DNS response.
	dnsResp := new(dns.Msg)
	if err := dnsResp.Unpack(respData); err != nil {
		return nil, fmt.Errorf("dns unpack: %w", err)
	}

	return dnsResp, nil
}

// resolveProxyAddr resolves a proxy tag to a SOCKS5 proxy address.
// It first checks the configured ProxyAddrResolver, then falls back
// to known defaults for well-known tags.
func (m *UpstreamManager) resolveProxyAddr(proxyTag string) string {
	m.mu.RLock()
	resolver := m.proxyAddrResolver
	m.mu.RUnlock()

	if resolver != nil {
		if addr := resolver(proxyTag); addr != "" {
			return addr
		}
	}

	// Fallback: check well-known default proxy addresses.
	// These can be overridden by the resolver.
	switch proxyTag {
	case "proxy":
		return "127.0.0.1:1080" // Common SOCKS5 proxy port
	}

	return ""
}

// exchangeWithProtocol sends a DNS query using the specified protocol and
// returns the response, round-trip time, and any error.
func (m *UpstreamManager) exchangeWithProtocol(upstream *UpstreamInstance, msg *dns.Msg, protocol string) (*dns.Msg, time.Duration, error) {
	// Create or reuse the DNS client for the specified protocol.
	client := m.getClientForProtocol(upstream, protocol)
	if client == nil {
		return nil, 0, fmt.Errorf("failed to create DNS client for %s", protocol)
	}

	// Use a context with timeout for the exchange.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, rtt, err := client.ExchangeContext(ctx, msg, upstream.Addr)
	if err != nil {
		return resp, rtt, err
	}

	return resp, rtt, nil
}

// getClientForProtocol returns a DNS client configured for the given protocol.
// It reuses the upstream's client if the protocol matches; otherwise, it creates
// a new client for the requested protocol.
func (m *UpstreamManager) getClientForProtocol(upstream *UpstreamInstance, protocol string) *dns.Client {
	// If the upstream already has a client with the matching protocol, reuse it.
	if upstream.Client != nil && upstream.Client.Net == protocol {
		return upstream.Client
	}

	// Create a new client for the requested protocol.
	// IMPORTANT: the client MUST carry SO_MARK=0x80 (newMarkedDnsClient),
	// otherwise its queries are hijacked by the transparent-proxy redirect
	// rules back into this DNS module, forming an infinite loop that grows
	// memory until the host is exhausted.
	return newMarkedDnsClient(protocol)
}

// ExchangeRaw sends a raw *dns.Msg to the upstream and returns the raw response.
// This is used for cases where the caller needs low-level access to the DNS
// message without DnsQuery/DnsResponse wrapping.
func (m *UpstreamManager) ExchangeRaw(upstream *UpstreamInstance, msg *dns.Msg) (*dns.Msg, time.Duration, error) {
	if upstream == nil {
		return nil, 0, fmt.Errorf("dns upstream: nil upstream")
	}
	if msg == nil {
		return nil, 0, fmt.Errorf("dns upstream: nil message")
	}

	protocol := upstream.Protocol
	if protocol == "" {
		protocol = "udp"
	}

	// Mark it too: a raw forward is still a query this process sends.
	markOutgoing(msg)

	client := m.getClientForProtocol(upstream, protocol)

	target := upstream.Addr
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if isDirectProxyTag(upstream.ProxyTag) {
		resolved, err := m.resolveDirectTarget(ctx, target)
		if err != nil {
			return nil, 0, fmt.Errorf("dns upstream: exchange raw: %w", err)
		}
		target = resolved
	}

	resp, rtt, err := client.ExchangeContext(ctx, msg, target)
	if err != nil {
		return nil, rtt, fmt.Errorf("dns upstream: exchange raw: %w", err)
	}

	// Handle UDP truncation → TCP fallback.
	if resp != nil && resp.Truncated && protocol == "udp" {
		log.Printf("[dns upstream] truncated raw response, falling back to TCP: %s",
			upstream.Addr)

		tcpClient := m.getClientForProtocol(upstream, "tcp")
		resp, rtt, err = tcpClient.Exchange(msg, target)
		if err != nil {
			return nil, rtt, fmt.Errorf("dns upstream: exchange raw tcp fallback: %w", err)
		}
	}

	return resp, rtt, nil
}

// exchangeViaDispatcher sends a DNS query through xray-core's internal routing
// dispatcher. It uses the RouteDispatcher to create a connection through
// xray-core's routing engine (like xray-core's traditional DNS module does),
// then performs DNS-over-TCP on that connection.
//
// This replaces the external SOCKS5 proxy approach with v2raya-core's built-in
// routing logic, supporting any outbound type (VMESS, VLESS, Trojan, etc.).
func (m *UpstreamManager) exchangeViaDispatcher(upstream *UpstreamInstance, query *DnsQuery, dispatcher RouteDispatcher) (*DnsResponse, error) {
	return m.exchangeViaDispatcherContext(context.Background(), upstream, query, dispatcher, 2)
}

func (m *UpstreamManager) exchangeViaDispatcherContext(parentCtx context.Context, upstream *UpstreamInstance, query *DnsQuery, dispatcher RouteDispatcher, maxAttempts int) (*DnsResponse, error) {
	if upstream == nil || dispatcher == nil {
		return nil, nil
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	if dnsDebugEnabled {
		dnsLogf("[dns upstream] exchange via xray routing: %s %s → %s (proxyTag=%s)",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr, upstream.ProxyTag)
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(query.Name), uint16(query.QType))
	msg.RecursionDesired = true

	// IMPORTANT: SetEdns0 MUST be called BEFORE AddECSSubnet.
	msg.SetEdns0(4096, true)
	markOutgoing(msg)
	if shouldSendUpstreamECS(upstream, query.ClientIP) {
		builder := NewResponseBuilder()
		builder.AddECSSubnet(msg, query.ClientIP)
	}

	if upstream.Protocol == "https" {
		dialOnce := func(ctx context.Context, addr string) (net.Conn, error) {
			return dispatcher.Dispatch(ctx, "tcp", addr, upstream.ProxyTag)
		}
		var (
			resp *dns.Msg
			rtt  time.Duration
			err  error
		)
		for attempt := 0; attempt < maxAttempts; attempt++ {
			if ctxErr := parentCtx.Err(); ctxErr != nil {
				err = ctxErr
				break
			}
			if attempt > 0 && !sleepWithContext(parentCtx, 100*time.Millisecond) {
				err = parentCtx.Err()
				break
			}
			resp, rtt, err = m.exchangeDoHContext(parentCtx, upstream, msg, dialOnce)
			if err == nil {
				return m.finishDispatched(upstream, query, resp, rtt)
			}
		}
		return nil, fmt.Errorf("dns upstream: doh via dispatcher: %w", err)
	}

	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return dispatcher.Dispatch(ctx, "tcp", addr, upstream.ProxyTag)
	}
	isTLS := upstream.Protocol == "tcp-tls" || upstream.Protocol == "tls"

	var (
		dnsResp *dns.Msg
		rtt     time.Duration
		err     error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctxErr := parentCtx.Err(); ctxErr != nil {
			err = ctxErr
			break
		}
		if attempt > 0 && !sleepWithContext(parentCtx, 100*time.Millisecond) {
			err = parentCtx.Err()
			break
		}
		ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
		dnsResp, rtt, err = m.exchangePooledStream(ctx, upstream, upstream.Addr, isTLS, msg, dial)
		cancel()
		if err == nil {
			return m.finishDispatched(upstream, query, dnsResp, rtt)
		}
	}
	return nil, fmt.Errorf("dns upstream: dispatcher retry failed: %w", err)
}

// finishDispatched validates an answer that came back through the
// dispatcher and wraps it.
func (m *UpstreamManager) finishDispatched(upstream *UpstreamInstance, query *DnsQuery, dnsResp *dns.Msg, rtt time.Duration) (*DnsResponse, error) {
	if err := ValidateResponse(dnsResp); err != nil {
		return nil, fmt.Errorf("dns upstream: invalid dispatcher response: %w", err)
	}
	if err := ValidateQuestionMatch(dnsResp, query.Name, query.QType); err != nil {
		return nil, fmt.Errorf("dns upstream: dispatcher question mismatch: %w", err)
	}

	var ttl uint32
	if len(dnsResp.Answer) > 0 {
		ttl = dnsResp.Answer[0].Header().Ttl
		for _, rr := range dnsResp.Answer[1:] {
			if rr.Header().Ttl < ttl {
				ttl = rr.Header().Ttl
			}
		}
	}

	resp := &DnsResponse{
		Query:      *query,
		RawMsg:     dnsResp,
		Rcode:      dnsResp.Rcode,
		Answer:     dnsResp.Answer,
		Authority:  dnsResp.Ns,
		Additional: dnsResp.Extra,
		TTL:        ttl,
		Upstream:   upstream.Addr,
		ProxyTag:   upstream.ProxyTag,
		RTT:        rtt,
		Cached:     false,
	}

	if dnsDebugEnabled {
		dnsLogf("[dns upstream] dispatcher response: %s %s → %s (rcode=%d, rtt=%v, answers=%d)",
			dns.Type(uint16(query.QType)).String(), query.Name, upstream.Addr,
			dnsResp.Rcode, rtt, len(dnsResp.Answer))
	}

	return resp, nil
}
