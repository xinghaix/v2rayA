package dns

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	maxUpstreamIdleConns     = 8
	maxConcurrentStreamConns = 8
	upstreamIdleConnMaxAge   = 45 * time.Second
)

var (
	upstreamCooldownThreshold = 2
	upstreamCooldownDuration  = 30 * time.Second
)

type pooledStreamConn struct {
	conn      net.Conn
	target    string
	idleSince time.Time
}

func isIPLiteralHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return net.ParseIP(host) != nil
}

func isDirectProxyTag(proxyTag string) bool {
	return proxyTag == "" || proxyTag == "direct"
}

// BootstrapResolver resolves a direct DNS upstream's hostname using marked/bound
// bootstrap sockets without touching the host's potentially hijacked resolver.
type BootstrapResolver func(ctx context.Context, host string) (ip string, ttl time.Duration, err error)

type bootstrapEntry struct {
	ip         string
	resolvedAt time.Time
	expiresAt  time.Time // zero means static/manual entry that does not expire
}

type bootstrapInFlight struct {
	done chan struct{}
	ip   string
	err  error
}

// BuildUpstreamKey builds a composite key for an upstream instance,
// combining the address and proxy channel tag.
func BuildUpstreamKey(addr, proxyTag string) string {
	return addr + "|" + proxyTag
}

// UpstreamInstance represents a single DNS upstream server instance.
type UpstreamInstance struct {
	// ID is the unique identifier for this upstream.
	ID string
	// Addr is the upstream server address (e.g., "8.8.8.8:53").
	Addr string
	// Protocol is the transport protocol: udp, tcp, dot, doh.
	Protocol string
	// ProxyTag is the proxy channel tag for routing.
	ProxyTag string
	// Client is the DNS client used to send queries.
	Client *dns.Client
	// Healthy indicates whether the upstream is currently healthy.
	Healthy bool
	// Bootstrap indicates whether this upstream is used for bootstrap resolution.
	Bootstrap bool
	// ServerName is the TLS server name of a tls or https upstream.
	ServerName string
	// doh is the HTTP client of an https upstream, built on first use.
	doh     atomic.Pointer[http.Client]
	dohOnce sync.Once

	isIPLiteral         bool
	tlsSessionOnce      sync.Once
	tlsSessionCache     tls.ClientSessionCache
	streamSemOnce       sync.Once
	streamSem           chan struct{}
	poolMu              sync.Mutex
	poolClosed          bool
	idleConns           []pooledStreamConn
	idleReaper          *time.Timer
	consecutiveFailures int
	cooldownUntil       time.Time
}

func newUpstreamInstance(id, addr, proto, proxyTag, serverName string, bootstrap bool) *UpstreamInstance {
	inst := &UpstreamInstance{
		ID:          id,
		Addr:        addr,
		Protocol:    proto,
		ProxyTag:    proxyTag,
		Healthy:     true,
		Bootstrap:   bootstrap,
		ServerName:  serverName,
		Client:      newMarkedDnsClient(proto),
		isIPLiteral: isIPLiteralHostPort(addr),
		streamSem:   make(chan struct{}, maxConcurrentStreamConns),
	}
	if proto == "tcp-tls" || proto == "tls" || proto == "https" {
		inst.getTLSSessionCache()
	}
	return inst
}

func (u *UpstreamInstance) acquireStreamSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	u.streamSemOnce.Do(func() {
		if u.streamSem == nil {
			u.streamSem = make(chan struct{}, maxConcurrentStreamConns)
		}
	})
	select {
	case u.streamSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (u *UpstreamInstance) releaseStreamSlot() {
	<-u.streamSem
}

func (u *UpstreamInstance) recordSuccess() {
	u.poolMu.Lock()
	u.consecutiveFailures = 0
	u.cooldownUntil = time.Time{}
	u.poolMu.Unlock()
}

func (u *UpstreamInstance) recordFailure() {
	u.poolMu.Lock()
	u.consecutiveFailures++
	if u.consecutiveFailures >= upstreamCooldownThreshold {
		u.cooldownUntil = time.Now().Add(upstreamCooldownDuration)
	}
	u.poolMu.Unlock()
}

func (u *UpstreamInstance) inCooldown(now time.Time) bool {
	u.poolMu.Lock()
	until := u.cooldownUntil
	u.poolMu.Unlock()
	return !until.IsZero() && now.Before(until)
}

func (u *UpstreamInstance) getTLSSessionCache() tls.ClientSessionCache {
	u.tlsSessionOnce.Do(func() {
		if u.tlsSessionCache == nil {
			u.tlsSessionCache = tls.NewLRUClientSessionCache(32)
		}
	})
	return u.tlsSessionCache
}

func (u *UpstreamInstance) scheduleIdleReaperLocked(now time.Time) {
	if u.poolClosed || len(u.idleConns) == 0 || u.idleReaper != nil {
		return
	}
	// idleConns is kept oldest-first (FIFO at index 0, LIFO pop at tail).
	delay := upstreamIdleConnMaxAge - now.Sub(u.idleConns[0].idleSince)
	if delay < 50*time.Millisecond {
		delay = 50 * time.Millisecond
	}
	u.idleReaper = time.AfterFunc(delay, u.reapExpiredIdleConns)
}

func (u *UpstreamInstance) reapExpiredIdleConns() {
	u.poolMu.Lock()
	u.idleReaper = nil
	if u.poolClosed || len(u.idleConns) == 0 {
		u.poolMu.Unlock()
		return
	}
	now := time.Now()
	var expired []net.Conn
	keep := u.idleConns[:0]
	for _, item := range u.idleConns {
		if now.Sub(item.idleSince) >= upstreamIdleConnMaxAge {
			expired = append(expired, item.conn)
		} else {
			keep = append(keep, item)
		}
	}
	for i := len(keep); i < len(u.idleConns); i++ {
		u.idleConns[i] = pooledStreamConn{}
	}
	u.idleConns = keep
	if len(u.idleConns) > 0 {
		u.scheduleIdleReaperLocked(now)
	}
	u.poolMu.Unlock()
	for _, c := range expired {
		_ = c.Close()
	}
}

func (u *UpstreamInstance) popIdleConn(target string) net.Conn {
	u.poolMu.Lock()
	n := len(u.idleConns)
	if n == 0 {
		u.poolMu.Unlock()
		return nil
	}
	now := time.Now()
	var picked net.Conn
	var stale []net.Conn
	for len(u.idleConns) > 0 {
		last := len(u.idleConns) - 1
		item := u.idleConns[last]
		u.idleConns[last] = pooledStreamConn{}
		u.idleConns = u.idleConns[:last]
		if item.target != target || now.Sub(item.idleSince) > upstreamIdleConnMaxAge {
			stale = append(stale, item.conn)
			continue
		}
		picked = item.conn
		break
	}
	if len(u.idleConns) == 0 && u.idleReaper != nil {
		u.idleReaper.Stop()
		u.idleReaper = nil
	}
	u.poolMu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
	return picked
}

func (u *UpstreamInstance) putIdleConn(target string, conn net.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	now := time.Now()
	u.poolMu.Lock()
	if u.poolClosed {
		u.poolMu.Unlock()
		_ = conn.Close()
		return
	}
	// Evict any expired head entries first so LIFO reuse does not starve cleanup.
	var stale []net.Conn
	if len(u.idleConns) > 0 && now.Sub(u.idleConns[0].idleSince) >= upstreamIdleConnMaxAge {
		keep := u.idleConns[:0]
		for _, item := range u.idleConns {
			if now.Sub(item.idleSince) >= upstreamIdleConnMaxAge {
				stale = append(stale, item.conn)
			} else {
				keep = append(keep, item)
			}
		}
		for i := len(keep); i < len(u.idleConns); i++ {
			u.idleConns[i] = pooledStreamConn{}
		}
		u.idleConns = keep
	}
	if len(u.idleConns) >= maxUpstreamIdleConns {
		stale = append(stale, u.idleConns[0].conn)
		copy(u.idleConns, u.idleConns[1:])
		u.idleConns[len(u.idleConns)-1] = pooledStreamConn{
			conn:      conn,
			target:    target,
			idleSince: now,
		}
	} else {
		u.idleConns = append(u.idleConns, pooledStreamConn{
			conn:      conn,
			target:    target,
			idleSince: now,
		})
	}
	u.scheduleIdleReaperLocked(now)
	u.poolMu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
}

func (u *UpstreamInstance) closeIdleConns() {
	u.poolMu.Lock()
	u.poolClosed = true
	if u.idleReaper != nil {
		u.idleReaper.Stop()
		u.idleReaper = nil
	}
	conns := u.idleConns
	u.idleConns = nil
	u.poolMu.Unlock()
	for _, item := range conns {
		if item.conn != nil {
			_ = item.conn.Close()
		}
	}
	if client := u.doh.Load(); client != nil {
		client.CloseIdleConnections()
	}
}

// CompositeKey returns the composite key for this instance.
func (u *UpstreamInstance) CompositeKey() string {
	return BuildUpstreamKey(u.Addr, u.ProxyTag)
}

// UpstreamManager manages a collection of DNS upstream servers.
type UpstreamManager struct {
	upstreams         map[string]*UpstreamInstance  // Composite key → instance
	upstreamsByID     map[string]*UpstreamInstance  // ID → instance (backward compatibility)
	proxyAddrResolver ProxyAddrResolver             // Resolver for proxy tag → SOCKS5 address (legacy)
	dispatcher        RouteDispatcher               // xray-core internal routing dispatcher
	bootstrapEntries  map[string]bootstrapEntry     // normalized hostname → cached IP + expiry (direct upstreams only)
	bootstrapInFlight map[string]*bootstrapInFlight // single-flight deduplication for lazy direct bootstrap
	bootstrapResolver BootstrapResolver             // direct marked-socket bootstrap resolver
	mu                sync.RWMutex
}

// Close releases all pooled idle TCP/DoT and DoH connections across upstreams.
func (m *UpstreamManager) Close() {
	m.mu.RLock()
	instances := make([]*UpstreamInstance, 0, len(m.upstreams))
	for _, u := range m.upstreams {
		instances = append(instances, u)
	}
	m.mu.RUnlock()
	for _, u := range instances {
		u.closeIdleConns()
	}
}

// NewUpstreamManager creates a new UpstreamManager from a list of upstream configurations.
func NewUpstreamManager(configs []UpstreamConfig) *UpstreamManager {
	m := &UpstreamManager{
		upstreams:         make(map[string]*UpstreamInstance),
		upstreamsByID:     make(map[string]*UpstreamInstance),
		bootstrapEntries:  make(map[string]bootstrapEntry),
		bootstrapInFlight: make(map[string]*bootstrapInFlight),
	}

	for _, cfg := range configs {
		id := cfg.ID
		if id == "" {
			id = cfg.Addr
		}

		proto := cfg.Protocol
		if proto == "" {
			proto = "udp"
		}

		proxyTag := cfg.ProxyTag
		if proxyTag == "" {
			proxyTag = "direct"
		}

		instance := newUpstreamInstance(id, cfg.Addr, proto, proxyTag, cfg.ServerName, cfg.Bootstrap)
		compositeKey := instance.CompositeKey()
		m.upstreams[compositeKey] = instance
		m.upstreamsByID[id] = instance
	}

	log.Printf("[dns upstream] created manager with %d upstreams", len(configs))
	return m
}

// GetUpstream returns the upstream instance with the given ID.
func (m *UpstreamManager) GetUpstream(id string) (*UpstreamInstance, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	u, ok := m.upstreamsByID[id]
	if !ok {
		u, ok = m.upstreams[id]
	}
	return u, ok
}

// GetUpstreamByKey returns the upstream instance with the given composite key
// (addr|proxyTag).
func (m *UpstreamManager) GetUpstreamByKey(compositeKey string) (*UpstreamInstance, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	u, ok := m.upstreams[compositeKey]
	return u, ok
}

// GetOrCreateUpstream retrieves an existing upstream instance for the given
// configuration, or creates a new one if it doesn't exist.
func (m *UpstreamManager) GetOrCreateUpstream(config UpstreamConfig) *UpstreamInstance {
	proxyTag := config.ProxyTag
	if proxyTag == "" {
		proxyTag = "direct"
	}

	compositeKey := BuildUpstreamKey(config.Addr, proxyTag)

	m.mu.RLock()
	if existing, ok := m.upstreams[compositeKey]; ok {
		m.mu.RUnlock()
		return existing
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.upstreams[compositeKey]; ok {
		return existing
	}

	id := config.ID
	if id == "" {
		id = config.Addr
	}

	proto := config.Protocol
	if proto == "" {
		proto = "udp"
	}

	instance := newUpstreamInstance(id, config.Addr, proto, proxyTag, config.ServerName, config.Bootstrap)

	m.upstreams[compositeKey] = instance
	m.upstreamsByID[id] = instance

	log.Printf("[dns upstream] created instance: key=%s addr=%s proxyTag=%s",
		compositeKey, config.Addr, proxyTag)

	return instance
}

// HealthCheck performs a health check on all upstream servers.
// Returns a map of composite key → health status.
func (m *UpstreamManager) HealthCheck() map[string]bool {
	m.mu.RLock()
	snapshot := make(map[string]*UpstreamInstance, len(m.upstreams))
	for key, upstream := range m.upstreams {
		snapshot[key] = upstream
	}
	m.mu.RUnlock()

	results := make(map[string]bool, len(snapshot))
	for key, upstream := range snapshot {
		healthy := m.pingUpstream(upstream)
		m.mu.Lock()
		upstream.Healthy = healthy
		m.mu.Unlock()
		results[key] = healthy
		log.Printf("[dns upstream] health check: %s (%s, proxy=%s) → healthy=%v",
			key, upstream.Addr, upstream.ProxyTag, healthy)
	}

	return results
}

// HealthCheckByProxyTag performs a health check on upstream instances
// matching the given proxy tag. This allows per-channel health checks.
func (m *UpstreamManager) HealthCheckByProxyTag(proxyTag string) map[string]bool {
	m.mu.RLock()
	snapshot := make(map[string]*UpstreamInstance)
	for key, upstream := range m.upstreams {
		if upstream.ProxyTag == proxyTag {
			snapshot[key] = upstream
		}
	}
	m.mu.RUnlock()

	results := make(map[string]bool, len(snapshot))
	for key, upstream := range snapshot {
		healthy := m.pingUpstream(upstream)
		m.mu.Lock()
		upstream.Healthy = healthy
		m.mu.Unlock()
		results[key] = healthy
	}

	return results
}

// pingUpstream performs a simple reachability check by sending an SOA query.
func (m *UpstreamManager) pingUpstream(upstream *UpstreamInstance) bool {
	client := upstream.Client
	if client == nil {
		return false
	}

	msg := new(dns.Msg)
	msg.SetQuestion(".", dns.TypeSOA)
	msg.RecursionDesired = true

	target := upstream.Addr
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if isDirectProxyTag(upstream.ProxyTag) {
		resolved, err := m.resolveDirectTarget(ctx, target)
		if err != nil {
			return false
		}
		target = resolved
	}

	// upstream.Client is always built by newMarkedDnsClient, whose Dialer
	// sets SO_MARK=0x80 on every socket (UDP included — miekg/dns dials via
	// net.Dialer, which honors Control for all socket types). The mark lets
	// health-check pings bypass the transparent-proxy DNS redirect rules.
	_, _, err := client.ExchangeContext(ctx, msg, target)
	return err == nil
}

// ListUpstreams returns a snapshot of all upstream instances.
func (m *UpstreamManager) ListUpstreams() []*UpstreamInstance {
	m.mu.RLock()
	defer m.mu.RUnlock()

	instances := make([]*UpstreamInstance, 0, len(m.upstreams))
	for _, u := range m.upstreams {
		instances = append(instances, u)
	}
	return instances
}
