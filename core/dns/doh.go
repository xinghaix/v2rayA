package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var dohBodyBufPool = sync.Pool{
	New: func() interface{} {
		return bytes.NewBuffer(make([]byte, 0, 1024))
	},
}

const (
	minBootstrapTTL          = 60 * time.Second
	maxBootstrapTTL          = time.Hour
	defaultBootstrapTTL      = 5 * time.Minute
	bootstrapRefreshCooldown = 15 * time.Second
)

// dohRootCAs, when set, replaces the system roots; tests point it at their
// server's certificate.
var dohRootCAs *x509.CertPool

// dialFunc opens the TCP connection an https or tls upstream is spoken over:
// the marked dialer for a direct upstream, the xray dispatcher for a proxied
// one. The address is host:port; the host may be the upstream's name.
type dialFunc func(ctx context.Context, addr string) (net.Conn, error)

func normalizeBootstrapHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func clampBootstrapTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return defaultBootstrapTTL
	}
	if ttl < minBootstrapTTL {
		return minBootstrapTTL
	}
	if ttl > maxBootstrapTTL {
		return maxBootstrapTTL
	}
	return ttl
}

// SetBootstrapIPs records static bootstrapped IPs for direct upstream hostnames,
// so a direct upstream is dialled by IP while TLS still verifies its name.
func (m *UpstreamManager) SetBootstrapIPs(ips map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries := make(map[string]bootstrapEntry, len(ips))
	for host, ip := range ips {
		key := normalizeBootstrapHost(host)
		if key == "" || ip == "" {
			continue
		}
		entries[key] = bootstrapEntry{ip: ip}
	}
	m.bootstrapEntries = entries
}

// setBootstrapEntries records TTL-bounded bootstrapped IPs resolved at startup.
func (m *UpstreamManager) setBootstrapEntries(entries map[string]bootstrapEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make(map[string]bootstrapEntry, len(entries))
	for host, entry := range entries {
		key := normalizeBootstrapHost(host)
		if key == "" || entry.ip == "" {
			continue
		}
		copied[key] = entry
	}
	m.bootstrapEntries = copied
}

// SetBootstrapResolver sets the lazy bootstrap resolver used for direct
// domain-based upstreams when a startup resolution failed or its TTL expired.
func (m *UpstreamManager) SetBootstrapResolver(resolver BootstrapResolver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bootstrapResolver = resolver
}

// dialTarget replaces a hostname by its cached bootstrapped IP; a query for the
// upstream's own name would otherwise come back to this module.
func (m *UpstreamManager) dialTarget(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if net.ParseIP(host) != nil {
		return addr
	}
	key := normalizeBootstrapHost(host)
	m.mu.RLock()
	entry, ok := m.bootstrapEntries[key]
	m.mu.RUnlock()
	if ok && entry.ip != "" {
		return net.JoinHostPort(entry.ip, port)
	}
	return addr
}

// resolveDirectTarget resolves a direct upstream's host:port to an IP:port
// using cached bootstrap entries or the marked-socket bootstrap resolver.
// When a bootstrap resolver is configured and resolution fails, it fails closed
// instead of falling back to the OS resolver (which may point at this module).
func (m *UpstreamManager) resolveDirectTarget(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, nil
	}
	if net.ParseIP(host) != nil {
		return addr, nil
	}
	key := normalizeBootstrapHost(host)
	if key == "" {
		return addr, nil
	}
	if key == "localhost" {
		return net.JoinHostPort("127.0.0.1", port), nil
	}

	// Fast path under RLock for cached bootstrap entries.
	m.mu.RLock()
	entry, hasEntry := m.bootstrapEntries[key]
	resolver := m.bootstrapResolver
	m.mu.RUnlock()
	now := time.Now()
	if hasEntry && entry.ip != "" && (entry.expiresAt.IsZero() || now.Before(entry.expiresAt)) {
		return net.JoinHostPort(entry.ip, port), nil
	}
	if resolver == nil {
		if hasEntry && entry.ip != "" {
			return net.JoinHostPort(entry.ip, port), nil
		}
		return addr, nil
	}

	m.mu.Lock()
	entry, hasEntry = m.bootstrapEntries[key]
	now = time.Now()
	if hasEntry && entry.ip != "" && (entry.expiresAt.IsZero() || now.Before(entry.expiresAt)) {
		m.mu.Unlock()
		return net.JoinHostPort(entry.ip, port), nil
	}
	resolver = m.bootstrapResolver
	if resolver == nil {
		m.mu.Unlock()
		if hasEntry && entry.ip != "" {
			return net.JoinHostPort(entry.ip, port), nil
		}
		return addr, nil
	}
	if call, waiting := m.bootstrapInFlight[key]; waiting {
		m.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return "", call.err
			}
			return net.JoinHostPort(call.ip, port), nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	call := &bootstrapInFlight{done: make(chan struct{})}
	if m.bootstrapInFlight == nil {
		m.bootstrapInFlight = make(map[string]*bootstrapInFlight)
	}
	m.bootstrapInFlight[key] = call
	m.mu.Unlock()

	go func() {
		resolveCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ip, ttl, resolveErr := resolver(resolveCtx, host)
		if resolveErr == nil && net.ParseIP(ip) == nil {
			resolveErr = fmt.Errorf("invalid bootstrap IP %q for %q", ip, host)
		}
		m.mu.Lock()
		if resolveErr == nil {
			now := time.Now()
			if m.bootstrapEntries == nil {
				m.bootstrapEntries = make(map[string]bootstrapEntry)
			}
			m.bootstrapEntries[key] = bootstrapEntry{
				ip:         ip,
				resolvedAt: now,
				expiresAt:  now.Add(clampBootstrapTTL(ttl)),
			}
			call.ip = ip
		} else {
			call.err = fmt.Errorf("dns bootstrap: failed to resolve direct upstream %q: %w", host, resolveErr)
		}
		delete(m.bootstrapInFlight, key)
		m.mu.Unlock()
		close(call.done)
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return "", call.err
		}
		return net.JoinHostPort(call.ip, port), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// invalidateBootstrap drops a TTL-managed bootstrap IP after a direct dial or
// TLS failure so IP rotations can recover without hammering bootstrap DNS.
func (m *UpstreamManager) invalidateBootstrap(addr, failedIP string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return
	}
	key := normalizeBootstrapHost(host)
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.bootstrapEntries[key]
	if !ok || entry.expiresAt.IsZero() {
		return
	}
	if failedIP != "" && entry.ip != failedIP {
		return
	}
	if !entry.resolvedAt.IsZero() && time.Since(entry.resolvedAt) < bootstrapRefreshCooldown {
		return
	}
	delete(m.bootstrapEntries, key)
}

// dohClient builds the upstream's HTTP client once: TLS is done here so the
// server name is the upstream's hostname whatever address was dialled, and
// the transport keeps the connection for the next query.
func (m *UpstreamManager) dohClient(upstream *UpstreamInstance, dial dialFunc) *http.Client {
	upstream.dohOnce.Do(func() {
		direct := isDirectProxyTag(upstream.ProxyTag)
		sessionCache := upstream.getTLSSessionCache()
		transport := &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialAddr := addr
				if direct {
					resolved, err := m.resolveDirectTarget(ctx, addr)
					if err != nil {
						return nil, err
					}
					dialAddr = resolved
				}
				raw, err := dial(ctx, dialAddr)
				if err != nil {
					if direct && dialAddr != addr {
						failedIP, _, _ := net.SplitHostPort(dialAddr)
						m.invalidateBootstrap(addr, failedIP)
					}
					return nil, err
				}
				serverName := upstream.ServerName
				if serverName == "" {
					serverName, _, _ = net.SplitHostPort(addr)
				}
				conn := tls.Client(raw, &tls.Config{
					ServerName:         serverName,
					RootCAs:            dohRootCAs,
					NextProtos:         []string{"h2", "http/1.1"},
					ClientSessionCache: sessionCache,
				})
				if err := conn.HandshakeContext(ctx); err != nil {
					raw.Close()
					if direct && dialAddr != addr {
						failedIP, _, _ := net.SplitHostPort(dialAddr)
						m.invalidateBootstrap(addr, failedIP)
					}
					return nil, err
				}
				return conn, nil
			},
		}
		upstream.doh.Store(&http.Client{Transport: transport, Timeout: 5 * time.Second})
	})
	return upstream.doh.Load()
}

// exchangeDoH sends msg to an https upstream as RFC 8484 POST and returns
// the answer. upstream.Addr is the URL.
func (m *UpstreamManager) exchangeDoH(upstream *UpstreamInstance, msg *dns.Msg, dial dialFunc) (*dns.Msg, time.Duration, error) {
	return m.exchangeDoHContext(context.Background(), upstream, msg, dial)
}

func (m *UpstreamManager) exchangeDoHContext(parentCtx context.Context, upstream *UpstreamInstance, msg *dns.Msg, dial dialFunc) (*dns.Msg, time.Duration, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, fmt.Errorf("dns pack: %w", err)
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream.Addr, bytes.NewReader(packed))
	if err != nil {
		return nil, 0, err
	}
	req.Header["Content-Type"] = []string{"application/dns-message"}
	req.Header["Accept"] = []string{"application/dns-message"}
	start := time.Now()
	resp, err := m.dohClient(upstream, dial).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, fmt.Errorf("doh %s: HTTP %d", upstream.Addr, resp.StatusCode)
	}
	buf := dohBodyBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 8192 {
			dohBodyBufPool.Put(buf)
		}
	}()

	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, dns.MaxMsgSize+1)); err != nil {
		return nil, 0, err
	}
	body := buf.Bytes()
	if len(body) > dns.MaxMsgSize {
		return nil, 0, fmt.Errorf("doh %s: response over %d bytes", upstream.Addr, dns.MaxMsgSize)
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(body); err != nil {
		return nil, 0, fmt.Errorf("dns unpack: %w", err)
	}
	return answer, time.Since(start), nil
}

// directDial is the dialFunc of a direct upstream: a marked socket, so the
// transparent-proxy rules let the connection out.
func directDial(ctx context.Context, addr string) (net.Conn, error) {
	return markedDialer().DialContext(ctx, "tcp", addr)
}

// tlsOver wraps a connection to a tls upstream and verifies the upstream's
// name; used where miekg/dns does not own the connection.
func tlsOver(ctx context.Context, raw net.Conn, serverName string) (net.Conn, error) {
	return tlsOverWithSession(ctx, raw, serverName, nil)
}

func tlsOverWithSession(ctx context.Context, raw net.Conn, serverName string, sessionCache tls.ClientSessionCache) (net.Conn, error) {
	conn := tls.Client(raw, &tls.Config{
		ServerName:         serverName,
		RootCAs:            dohRootCAs,
		ClientSessionCache: sessionCache,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}
