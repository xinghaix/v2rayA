package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/httpClient"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const (
	certPinProbeTimeout              = 4 * time.Second
	certPinMaxConcurrent             = 8
	certPinSystemValidRecheck        = 24 * time.Hour
	certPinMonitorQueueSize          = 128
	certPinMonitorBatchLimit         = 16
	defaultCertPinSingleNodeTick     = 1 * time.Minute
	defaultCertPinSingleNodeRecheck  = 10 * time.Minute
)

var defaultCertPinBackoffSchedule = []time.Duration{
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	30 * time.Minute,
	60 * time.Minute,
}

// CertProbeResult holds the peer certificate metadata returned by a direct
// TLS or QUIC probe.
type CertProbeResult struct {
	LeafSHA256  string `json:"leafSha256"`
	ChainSHA256 string `json:"chainSha256"`
	SystemValid bool   `json:"systemValid"`
	Subject     string `json:"subject,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	NotAfter    string `json:"notAfter,omitempty"`
}

// CertPinRefreshResult reports the outcome of a manual or API-triggered pin
// refresh for one node or endpoint.
type CertPinRefreshResult struct {
	SHA256      string `json:"sha256"`
	ChainSHA256 string `json:"chainSha256,omitempty"`
	Status      string `json:"status"`
	SystemValid bool   `json:"systemValid"`
	Subject     string `json:"subject,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	NotAfter    string `json:"notAfter,omitempty"`
	Changed     bool   `json:"changed"`
	Reloaded    bool   `json:"reloaded"`
}

var (
	probeCertTargetFn             = probeCertTargetLive
	certPinNow                    = time.Now
	certPinBackoffSchedule        = defaultCertPinBackoffSchedule
	certPinSingleNodeTickInterval = defaultCertPinSingleNodeTick
	certPinSingleNodeRecheck      = defaultCertPinSingleNodeRecheck
	certPinReloadCoreFn           = v2ray.UpdateV2RayConfig
	certPinIsRunningFn            = func() bool { return v2ray.ProcessManager.Running() }

	certPinFlightMu sync.Mutex
	certPinFlights  = make(map[string]*certPinFlight)

	activeCertPinMonitorMu sync.Mutex
	activeCertPinMonitor   *certPinMonitor
)

func certPinBackoffDuration(attempt int) time.Duration {
	sched := certPinBackoffSchedule
	if len(sched) == 0 {
		sched = defaultCertPinBackoffSchedule
	}
	if attempt <= 1 {
		return sched[0]
	}
	idx := attempt - 1
	if idx >= len(sched) {
		idx = len(sched) - 1
	}
	return sched[idx]
}

// ResetCertPinBackoff clears backoff timers for the given pin keys (for example
// after a manual refresh or subscription update) so future self-heal checks run
// immediately without waiting for stale backoff windows.
func ResetCertPinBackoff(keys ...string) {
	if len(keys) == 0 {
		return
	}
	activeCertPinMonitorMu.Lock()
	m := activeCertPinMonitor
	activeCertPinMonitorMu.Unlock()
	if m != nil {
		m.resetKeys(keys...)
	}
}

type certPinFlight struct {
	done chan struct{}
	res  *CertProbeResult
	err  error
}

func init() {
	v2ray.EnsureCertPinsHook = func(targets []serverObj.CertPinTarget) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = EnsureCertPins(ctx, targets, false)
	}
}

func probeCertTargetSingleFlight(ctx context.Context, target serverObj.CertPinTarget) (*CertProbeResult, error) {
	key := target.Key()
	certPinFlightMu.Lock()
	if fl, ok := certPinFlights[key]; ok {
		certPinFlightMu.Unlock()
		select {
		case <-fl.done:
			return fl.res, fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	fl := &certPinFlight{done: make(chan struct{})}
	certPinFlights[key] = fl
	certPinFlightMu.Unlock()

	go func() {
		probeCtx, cancel := context.WithTimeout(context.Background(), certPinProbeTimeout)
		defer cancel()
		res, err := probeCertTargetFn(probeCtx, target)
		fl.res, fl.err = res, err
		certPinFlightMu.Lock()
		delete(certPinFlights, key)
		certPinFlightMu.Unlock()
		close(fl.done)
	}()

	select {
	case <-fl.done:
		return fl.res, fl.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func probeCertTargetLive(ctx context.Context, target serverObj.CertPinTarget) (*CertProbeResult, error) {
	if strings.TrimSpace(target.Address) == "" || target.Port <= 0 || target.Port > 65535 {
		return nil, fmt.Errorf("invalid certificate probe target %q:%d", target.Address, target.Port)
	}
	switch strings.ToLower(strings.TrimSpace(target.Network)) {
	case "", "tcp":
		return probeTCPCertTarget(ctx, target)
	case "quic":
		return probeQUICCertTarget(ctx, target)
	default:
		return nil, fmt.Errorf("unsupported certificate probe network %q", target.Network)
	}
}

func probeTCPCertTarget(ctx context.Context, target serverObj.CertPinTarget) (*CertProbeResult, error) {
	timeout := certPinProbeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	bypass := v2ray.IsTransparentOn(configure.GetSettingNotNil())
	dialer := httpClient.DirectDialer(timeout, bypass)
	addr := net.JoinHostPort(target.Address, strconv.Itoa(target.Port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer rawConn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	var captured [][]byte
	var mu sync.Mutex
	tlsCfg := &tls.Config{
		ServerName:         target.ServerName,
		NextProtos:         target.ALPN,
		InsecureSkipVerify: true, // #nosec G402 -- intentional TOFU peer cert probe
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			mu.Lock()
			captured = make([][]byte, len(rawCerts))
			for i, c := range rawCerts {
				captured[i] = append([]byte(nil), c...)
			}
			mu.Unlock()
			return nil
		},
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		mu.Lock()
		got := captured
		mu.Unlock()
		if len(got) == 0 {
			return nil, fmt.Errorf("tls handshake %s (sni=%q): %w", addr, target.ServerName, err)
		}
		return summarizePeerCerts(got, target.ServerName)
	}
	mu.Lock()
	got := captured
	mu.Unlock()
	if len(got) == 0 {
		for _, c := range tlsConn.ConnectionState().PeerCertificates {
			got = append(got, append([]byte(nil), c.Raw...))
		}
	}
	return summarizePeerCerts(got, target.ServerName)
}

func probeQUICCertTarget(ctx context.Context, target serverObj.CertPinTarget) (*CertProbeResult, error) {
	binPath, err := where.GetV2rayBinPath()
	if err != nil {
		return nil, fmt.Errorf("locate v2raya_core: %w", err)
	}
	timeout := certPinProbeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	addr := net.JoinHostPort(target.Address, strconv.Itoa(target.Port))
	args := []string{
		"probe-cert",
		"-network", "quic",
		"-address", addr,
		"-timeout", timeout.String(),
	}
	if target.ServerName != "" {
		args = append(args, "-sni", target.ServerName)
	}
	if len(target.ALPN) > 0 {
		args = append(args, "-alpn", strings.Join(target.ALPN, ","))
	}
	if target.Obfs != "" {
		args = append(args, "-obfs", target.Obfs)
		if target.ObfsPassword != "" {
			args = append(args, "-obfs-password", target.ObfsPassword)
		}
	}
	setting := configure.GetSettingNotNil()
	if v2ray.IsTransparentOn(setting) {
		args = append(args, "-bypass")
		if iface := v2ray.TunEgressInterfaceIfTun(setting); iface != "" {
			args = append(args, "-iface", iface)
		}
	}

	cmd := exec.CommandContext(ctx, binPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("quic cert probe %s: %s", addr, detail)
		}
		return nil, fmt.Errorf("quic cert probe %s: %w", addr, err)
	}
	var res CertProbeResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		return nil, fmt.Errorf("parse quic cert probe output: %w", err)
	}
	if res.LeafSHA256 == "" {
		return nil, fmt.Errorf("quic cert probe returned empty certificate fingerprint")
	}
	return &res, nil
}

func summarizePeerCerts(rawCerts [][]byte, serverName string) (*CertProbeResult, error) {
	if len(rawCerts) == 0 {
		return nil, fmt.Errorf("peer presented no certificates")
	}
	leafSum := sha256.Sum256(rawCerts[0])
	chainSum := foldCertChainSHA256(rawCerts)
	res := &CertProbeResult{
		LeafSHA256:  hex.EncodeToString(leafSum[:]),
		ChainSHA256: hex.EncodeToString(chainSum),
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			continue
		}
		certs = append(certs, c)
	}
	if len(certs) > 0 {
		leaf := certs[0]
		res.Subject = leaf.Subject.String()
		res.Issuer = leaf.Issuer.String()
		if !leaf.NotAfter.IsZero() {
			res.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		intermediates := x509.NewCertPool()
		for _, c := range certs[1:] {
			intermediates.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       serverName,
			Intermediates: intermediates,
			CurrentTime:   certPinNow(),
		}); err == nil {
			res.SystemValid = true
		}
	}
	return res, nil
}

func foldCertChainSHA256(rawCerts [][]byte) []byte {
	var hashValue []byte
	for _, raw := range rawCerts {
		out := sha256.Sum256(raw)
		if hashValue == nil {
			hashValue = out[:]
		} else {
			combined := make([]byte, 0, len(hashValue)+len(out))
			combined = append(combined, hashValue...)
			combined = append(combined, out[:]...)
			next := sha256.Sum256(combined)
			hashValue = next[:]
		}
	}
	return hashValue
}

func certPinNeedsProbe(rec *configure.CertPinRecord, force bool, now time.Time) bool {
	if force || rec == nil {
		return true
	}
	switch rec.Status {
	case configure.CertPinStatusPinned:
		return strings.TrimSpace(rec.SHA256) == ""
	case configure.CertPinStatusSystemValid:
		if rec.UpdatedAt == "" {
			return true
		}
		updatedAt, err := time.Parse(time.RFC3339, rec.UpdatedAt)
		if err != nil {
			return true
		}
		return now.Sub(updatedAt) >= certPinSystemValidRecheck
	default:
		return true
	}
}

func certPinRecordFromProbe(key string, res *CertProbeResult, now time.Time) configure.CertPinRecord {
	status := configure.CertPinStatusPinned
	pin := strings.ToLower(strings.TrimSpace(res.LeafSHA256))
	if res.SystemValid {
		status = configure.CertPinStatusSystemValid
		pin = ""
	}
	return configure.CertPinRecord{
		PinKey:    key,
		SHA256:    pin,
		Status:    status,
		Subject:   res.Subject,
		Issuer:    res.Issuer,
		NotAfter:  res.NotAfter,
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}
}

func certPinEffectiveChanged(prev *configure.CertPinRecord, next configure.CertPinRecord) bool {
	if prev == nil {
		return next.Status == configure.CertPinStatusPinned && next.SHA256 != ""
	}
	return prev.Status != next.Status || !strings.EqualFold(prev.SHA256, next.SHA256)
}

// EnsureCertPins probes any deduplicated target that is missing a stored TOFU
// pin (or all targets when force is true) and persists the results in SQLite.
// It returns true if any stored effective pin state changed.
func EnsureCertPins(ctx context.Context, targets []serverObj.CertPinTarget, force bool) bool {
	if len(targets) == 0 {
		return false
	}
	now := certPinNow()
	seen := make(map[string]struct{}, len(targets))
	toProbe := make([]serverObj.CertPinTarget, 0, len(targets))
	prevByKey := make(map[string]*configure.CertPinRecord, len(targets))
	for _, target := range targets {
		key := target.Key()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		existing, found := configure.GetCertPin(key)
		if found {
			prevByKey[key] = existing
		}
		if certPinNeedsProbe(existing, force, now) {
			toProbe = append(toProbe, target)
		}
	}
	if len(toProbe) == 0 {
		return false
	}

	sem := make(chan struct{}, certPinMaxConcurrent)
	var wg sync.WaitGroup
	var changedMu sync.Mutex
	changed := false

	for _, target := range toProbe {
		wg.Add(1)
		go func(t serverObj.CertPinTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			res, err := probeCertTargetSingleFlight(ctx, t)
			if err != nil {
				log.Warn("[CertPin] probe failed for %s:%d (sni=%q, net=%s): %v", t.Address, t.Port, t.ServerName, t.Network, err)
				return
			}
			key := t.Key()
			next := certPinRecordFromProbe(key, res, certPinNow())
			if err := configure.UpsertCertPin(next); err != nil {
				log.Warn("[CertPin] failed to persist pin for %s: %v", key, err)
				return
			}
			if certPinEffectiveChanged(prevByKey[key], next) {
				if next.Status == configure.CertPinStatusPinned {
					log.Info("[CertPin] auto-pinned certificate for %s:%d (sni=%q): sha256=%s", t.Address, t.Port, t.ServerName, next.SHA256)
				} else {
					log.Info("[CertPin] certificate for %s:%d (sni=%q) is valid against system CAs; skipping pin", t.Address, t.Port, t.ServerName)
				}
				changedMu.Lock()
				changed = true
				changedMu.Unlock()
			}
		}(target)
	}
	wg.Wait()
	return changed
}

// EnsureCertPinsForWhiches resolves auto-pin targets for the provided nodes
// respecting both global and per-subscription autoPinCert settings.
func EnsureCertPinsForWhiches(ctx context.Context, whiches []*configure.Which, force bool) bool {
	if len(whiches) == 0 {
		return false
	}
	setting := configure.GetSettingNotNil()
	loc := configure.NewLocator()
	subs := loc.Subscriptions()
	var targets []serverObj.CertPinTarget
	for _, w := range whiches {
		if w == nil {
			continue
		}
		var sub *configure.SubscriptionRaw
		if w.TYPE == configure.SubscriptionServerType {
			if w.Sub < 0 || w.Sub >= len(subs) || subs[w.Sub].Disabled {
				continue
			}
			sub = &subs[w.Sub]
		}
		if !configure.EffectiveAutoPinCert(setting, sub) {
			continue
		}
		sr, err := loc.Locate(&w.NodeRef)
		if err != nil || sr == nil || sr.ServerObj == nil {
			continue
		}
		if target, ok := serverObj.ShouldAutoPin(sr.ServerObj); ok {
			targets = append(targets, target)
		}
	}
	return EnsureCertPins(ctx, targets, force)
}

// RefreshConnectedSubscriptionCertPins re-probes connected skip-cert-verify
// nodes belonging to subscription subIndex after an update or rollback so
// rotated self-signed certificates are picked up immediately.
func RefreshConnectedSubscriptionCertPins(ctx context.Context, subIndex int) bool {
	sub := configure.GetSubscription(subIndex)
	if sub == nil || sub.Disabled {
		return false
	}
	setting := configure.GetSettingNotNil()
	if !configure.EffectiveAutoPinCert(setting, sub) {
		return false
	}
	css := configure.GetConnectedServers()
	if css == nil || css.Len() == 0 {
		return false
	}
	var targets []serverObj.CertPinTarget
	for _, ref := range css.Get() {
		if ref.TYPE != configure.SubscriptionServerType || ref.Sub != subIndex {
			continue
		}
		if ref.ID <= 0 || ref.ID > len(sub.Servers) || sub.Servers[ref.ID-1].ServerObj == nil {
			continue
		}
		if target, ok := serverObj.ShouldAutoPin(sub.Servers[ref.ID-1].ServerObj); ok {
			targets = append(targets, target)
		}
	}
	if len(targets) == 0 {
		return false
	}
	keys := make([]string, 0, len(targets))
	for _, target := range targets {
		keys = append(keys, target.Key())
	}
	ResetCertPinBackoff(keys...)
	return EnsureCertPins(ctx, targets, true)
}

// PreparedNodeCertPin captures the target metadata needed to probe one node's
// peer certificate outside the global mutation lock.
type PreparedNodeCertPin struct {
	Ref            configure.NodeRef
	Target         serverObj.CertPinTarget
	IsAutoPinNode  bool
	AutoPinEnabled bool
}

// PrepareNodeCertPinRefresh validates ref and extracts its TLS/QUIC probe
// target under ConfigurationMu.
func PrepareNodeCertPinRefresh(ref configure.NodeRef) (*PreparedNodeCertPin, error) {
	setting := configure.GetSettingNotNil()
	loc := configure.NewLocator()
	var sub *configure.SubscriptionRaw
	if ref.TYPE == configure.SubscriptionServerType {
		subs := loc.Subscriptions()
		if ref.Sub < 0 || ref.Sub >= len(subs) {
			return nil, common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d does not exist", ref.Sub+1), map[string]interface{}{"id": ref.Sub + 1})
		}
		if subs[ref.Sub].Disabled {
			return nil, subscriptionDisabledError(ref.Sub)
		}
		sub = &subs[ref.Sub]
	}
	sr, err := loc.Locate(&ref)
	if err != nil || sr == nil || sr.ServerObj == nil {
		return nil, common.Coded("SERVER_NOT_FOUND", fmt.Errorf("server could not be located; reload the page"), nil)
	}
	target, ok := serverObj.ProbeTargetOf(sr.ServerObj)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not use TLS/QUIC certificate pinning", sr.ServerObj.GetProtocol())
	}
	_, isAutoPinNode := serverObj.ShouldAutoPin(sr.ServerObj)
	return &PreparedNodeCertPin{
		Ref:            ref,
		Target:         target,
		IsAutoPinNode:  isAutoPinNode,
		AutoPinEnabled: configure.EffectiveAutoPinCert(setting, sub),
	}, nil
}

// FetchPreparedNodeCertPin performs the network TLS/QUIC probe without holding
// the global mutation lock.
func FetchPreparedNodeCertPin(ctx context.Context, plan *PreparedNodeCertPin) (*CertProbeResult, error) {
	probeRes, err := probeCertTargetSingleFlight(ctx, plan.Target)
	if err != nil {
		return nil, fmt.Errorf("could not fetch peer certificate from %s:%d: %w", plan.Target.Address, plan.Target.Port, err)
	}
	return probeRes, nil
}

// CommitNodeCertPinRefresh persists the probed pin under the caller's mutation
// lock and reloads the running core when an active connected skip-cert-verify
// node's effective pin changed.
func CommitNodeCertPinRefresh(plan *PreparedNodeCertPin, probeRes *CertProbeResult) (*CertPinRefreshResult, error) {
	key := plan.Target.Key()
	prev, _ := configure.GetCertPin(key)
	next := certPinRecordFromProbe(key, probeRes, certPinNow())
	changed := certPinEffectiveChanged(prev, next)
	if plan.IsAutoPinNode {
		if err := configure.UpsertCertPin(next); err != nil {
			return nil, fmt.Errorf("failed to save certificate pin: %w", err)
		}
		ResetCertPinBackoff(key)
	}

	reloaded := false
	if plan.IsAutoPinNode && plan.AutoPinEnabled && changed && certPinIsRunningFn() && isNodeConnectedLocked(plan.Ref) {
		if err := certPinReloadCoreFn(); err != nil {
			return nil, fmt.Errorf("certificate pin updated, but core reload failed: %w", err)
		}
		reloaded = true
	}

	return &CertPinRefreshResult{
		SHA256:      probeRes.LeafSHA256,
		ChainSHA256: probeRes.ChainSHA256,
		Status:      next.Status,
		SystemValid: probeRes.SystemValid,
		Subject:     probeRes.Subject,
		Issuer:      probeRes.Issuer,
		NotAfter:    probeRes.NotAfter,
		Changed:     changed,
		Reloaded:    reloaded,
	}, nil
}

// RefreshNodeCertPin probes the live peer certificate for one standalone or
// subscription node, updates its stored TOFU pin when applicable, and reloads
// the running core if the node is connected and the effective pin changed.
func RefreshNodeCertPin(ctx context.Context, ref configure.NodeRef) (*CertPinRefreshResult, error) {
	ConfigurationMu.Lock()
	plan, err := PrepareNodeCertPinRefresh(ref)
	ConfigurationMu.Unlock()
	if err != nil {
		return nil, err
	}
	probeRes, err := FetchPreparedNodeCertPin(ctx, plan)
	if err != nil {
		return nil, err
	}
	ConfigurationMu.Lock()
	defer ConfigurationMu.Unlock()
	return CommitNodeCertPinRefresh(plan, probeRes)
}

// ProbeEndpointCertPin probes an arbitrary TLS/QUIC endpoint without mutating
// the database, used by the standalone server editor to populate pinnedPeerCertSha256.
func ProbeEndpointCertPin(ctx context.Context, target serverObj.CertPinTarget) (*CertPinRefreshResult, error) {
	target.Address = strings.TrimSpace(target.Address)
	target.ServerName = strings.TrimSpace(target.ServerName)
	target.Network = strings.ToLower(strings.TrimSpace(target.Network))
	if target.Network == "" {
		target.Network = "tcp"
	}
	if target.Address == "" || target.Port <= 0 || target.Port > 65535 {
		return nil, fmt.Errorf("address and valid port (1-65535) are required")
	}
	if target.Network != "tcp" && target.Network != "quic" {
		return nil, fmt.Errorf("network must be tcp or quic")
	}
	if target.ServerName == "" {
		target.ServerName = target.Address
	}
	res, err := probeCertTargetSingleFlight(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("could not fetch peer certificate from %s:%d: %w", target.Address, target.Port, err)
	}
	status := configure.CertPinStatusPinned
	if res.SystemValid {
		status = configure.CertPinStatusSystemValid
	}
	return &CertPinRefreshResult{
		SHA256:      res.LeafSHA256,
		ChainSHA256: res.ChainSHA256,
		Status:      status,
		SystemValid: res.SystemValid,
		Subject:     res.Subject,
		Issuer:      res.Issuer,
		NotAfter:    res.NotAfter,
	}, nil
}

func isNodeConnectedLocked(target configure.NodeRef) bool {
	css := configure.GetConnectedServers()
	if css == nil {
		return false
	}
	for _, ref := range css.Get() {
		if ref.TYPE == target.TYPE && ref.ID == target.ID && (target.TYPE != configure.SubscriptionServerType || ref.Sub == target.Sub) {
			return true
		}
	}
	return false
}

type certPinHealState struct {
	attempts    int
	nextAllowed time.Time
	lastChecked time.Time
}

type certPinMonitor struct {
	mu     sync.Mutex
	states map[string]*certPinHealState
	queue  chan []v2ray.OutboundStatus
}

func newCertPinMonitor() *certPinMonitor {
	return &certPinMonitor{
		states: make(map[string]*certPinHealState),
		queue:  make(chan []v2ray.OutboundStatus, certPinMonitorQueueSize),
	}
}

func (m *certPinMonitor) resetKeys(keys ...string) {
	m.mu.Lock()
	for _, key := range keys {
		delete(m.states, key)
	}
	m.mu.Unlock()
}

func (m *certPinMonitor) pruneStaleLocked(now time.Time) {
	if len(m.states) <= 512 {
		return
	}
	cutoff := now.Add(-2 * time.Hour)
	for key, st := range m.states {
		if (st.nextAllowed.IsZero() || st.nextAllowed.Before(cutoff)) &&
			(st.lastChecked.IsZero() || st.lastChecked.Before(cutoff)) {
			delete(m.states, key)
		}
	}
}

// StartCertPinMonitor hooks ObservatoryProducer updates and runs a lightweight
// periodic check for single-node proxy groups (which have no Observatory) so
// connected skip-cert-verify nodes automatically self-heal when certificates
// rotate, using per-target exponential backoff when nodes remain unreachable.
func StartCertPinMonitor() func() {
	m := newCertPinMonitor()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	activeCertPinMonitorMu.Lock()
	activeCertPinMonitor = m
	activeCertPinMonitorMu.Unlock()

	v2ray.OnObservatoryUpdateHook = func(_ string, statuses []v2ray.OutboundStatus) {
		if len(statuses) == 0 {
			return
		}
		cp := make([]v2ray.OutboundStatus, len(statuses))
		copy(cp, statuses)
		select {
		case m.queue <- cp:
		default:
		}
	}

	tickInterval := certPinSingleNodeTickInterval
	if tickInterval <= 0 {
		tickInterval = defaultCertPinSingleNodeTick
	}

	go func() {
		defer close(done)
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case batch := <-m.queue:
				m.handleBatch(ctx, batch)
			case <-ticker.C:
				m.checkSingleNodeGroups(ctx)
			}
		}
	}()

	return func() {
		v2ray.OnObservatoryUpdateHook = nil
		activeCertPinMonitorMu.Lock()
		if activeCertPinMonitor == m {
			activeCertPinMonitor = nil
		}
		activeCertPinMonitorMu.Unlock()
		cancel()
		<-done
	}
}

func (m *certPinMonitor) handleBatch(ctx context.Context, statuses []v2ray.OutboundStatus) {
	if !certPinIsRunningFn() {
		return
	}
	hasDead := false
	for i := range statuses {
		if statuses[i].Which != nil && !statuses[i].Alive && statuses[i].LastTryTime > 0 {
			hasDead = true
			break
		}
	}
	if !hasDead {
		m.mu.Lock()
		hasTrackedStates := len(m.states) > 0
		m.mu.Unlock()
		if !hasTrackedStates {
			return
		}
	}
	ConfigurationMu.Lock()
	setting := configure.GetSettingNotNil()
	loc := configure.NewLocator()
	subs := loc.Subscriptions()
	type candidate struct {
		ref    configure.NodeRef
		target serverObj.CertPinTarget
	}
	var aliveKeys []string
	var deadCandidates []candidate
	seenDead := make(map[string]struct{})
	for _, st := range statuses {
		if st.Which == nil {
			continue
		}
		ref := st.Which.NodeRef
		var sub *configure.SubscriptionRaw
		if ref.TYPE == configure.SubscriptionServerType {
			if ref.Sub < 0 || ref.Sub >= len(subs) || subs[ref.Sub].Disabled {
				continue
			}
			sub = &subs[ref.Sub]
		}
		sr, err := loc.Locate(&ref)
		if err != nil || sr == nil || sr.ServerObj == nil {
			continue
		}
		target, ok := serverObj.ShouldAutoPin(sr.ServerObj)
		if !ok {
			continue
		}
		key := target.Key()
		if st.Alive {
			aliveKeys = append(aliveKeys, key)
			continue
		}
		if st.LastTryTime <= 0 || !configure.EffectiveAutoPinCert(setting, sub) {
			continue
		}
		if _, dup := seenDead[key]; dup {
			continue
		}
		seenDead[key] = struct{}{}
		deadCandidates = append(deadCandidates, candidate{ref: ref, target: target})
		if len(deadCandidates) >= certPinMonitorBatchLimit {
			break
		}
	}
	ConfigurationMu.Unlock()

	now := certPinNow()
	m.mu.Lock()
	for _, key := range aliveKeys {
		delete(m.states, key)
	}
	m.pruneStaleLocked(now)
	ready := make([]candidate, 0, len(deadCandidates))
	for _, cand := range deadCandidates {
		key := cand.target.Key()
		st := m.states[key]
		if st != nil && !st.nextAllowed.IsZero() && now.Before(st.nextAllowed) {
			continue
		}
		if st == nil {
			st = &certPinHealState{}
			m.states[key] = st
		}
		// Tentatively reserve the next backoff slot while probing so concurrent
		// Observatory batches do not stampede the same endpoint.
		st.nextAllowed = now.Add(certPinBackoffDuration(st.attempts + 1))
		ready = append(ready, cand)
	}
	m.mu.Unlock()

	if len(ready) == 0 {
		return
	}

	changedAny := false
	for _, cand := range ready {
		if ctx.Err() != nil {
			return
		}
		key := cand.target.Key()
		prev, _ := configure.GetCertPin(key)
		res, err := probeCertTargetSingleFlight(ctx, cand.target)
		probeTime := certPinNow()
		if err != nil {
			log.Debug("[CertPin] self-heal probe failed for %s:%d: %v", cand.target.Address, cand.target.Port, err)
			m.recordBackoff(key, probeTime)
			continue
		}
		next := certPinRecordFromProbe(key, res, probeTime)
		if !certPinEffectiveChanged(prev, next) {
			// Node is down for a non-cert reason; back off exponentially until it recovers.
			m.recordBackoff(key, probeTime)
			continue
		}
		if err := configure.UpsertCertPin(next); err != nil {
			log.Warn("[CertPin] self-heal failed to save pin for %s: %v", key, err)
			m.recordBackoff(key, probeTime)
			continue
		}
		log.Info("[CertPin] detected rotated certificate for %s:%d (sni=%q); updated pin status=%s", cand.target.Address, cand.target.Port, cand.target.ServerName, next.Status)
		m.recordHealed(key, probeTime)
		changedAny = true
	}

	if !changedAny || ctx.Err() != nil {
		return
	}

	m.reloadAfterSelfHeal()
}

func (m *certPinMonitor) checkSingleNodeGroups(ctx context.Context) {
	if !certPinIsRunningFn() || ctx.Err() != nil {
		return
	}

	type singleCandidate struct {
		target       serverObj.CertPinTarget
		prev         *configure.CertPinRecord
		needsInitial bool
	}

	now := certPinNow()
	ConfigurationMu.Lock()
	css := configure.GetConnectedServers()
	if css == nil || css.Len() == 0 {
		ConfigurationMu.Unlock()
		return
	}
	groupCounts := make(map[string]int)
	for _, w := range css.Get() {
		groupCounts[w.Outbound]++
	}
	hasSingleNodeGroup := false
	for _, c := range groupCounts {
		if c == 1 {
			hasSingleNodeGroup = true
			break
		}
	}
	if !hasSingleNodeGroup {
		ConfigurationMu.Unlock()
		return
	}
	setting := configure.GetSettingNotNil()
	loc := configure.NewLocator()
	subs := loc.Subscriptions()
	observatoryKeys := make(map[string]struct{})
	var rawCandidates []singleCandidate
	for _, w := range css.Get() {
		var sub *configure.SubscriptionRaw
		if w.TYPE == configure.SubscriptionServerType {
			if w.Sub < 0 || w.Sub >= len(subs) || subs[w.Sub].Disabled {
				continue
			}
			sub = &subs[w.Sub]
		}
		if !configure.EffectiveAutoPinCert(setting, sub) {
			continue
		}
		sr, err := loc.Locate(w)
		if err != nil || sr == nil || sr.ServerObj == nil {
			continue
		}
		target, ok := serverObj.ShouldAutoPin(sr.ServerObj)
		if !ok {
			continue
		}
		if groupCounts[w.Outbound] > 1 {
			observatoryKeys[target.Key()] = struct{}{}
			continue
		}
		prev, _ := configure.GetCertPin(target.Key())
		rawCandidates = append(rawCandidates, singleCandidate{
			target:       target,
			prev:         prev,
			needsInitial: certPinNeedsProbe(prev, false, now),
		})
	}
	ConfigurationMu.Unlock()

	if len(rawCandidates) == 0 {
		return
	}

	recheckInterval := certPinSingleNodeRecheck
	if recheckInterval <= 0 {
		recheckInterval = defaultCertPinSingleNodeRecheck
	}

	m.mu.Lock()
	m.pruneStaleLocked(now)
	seen := make(map[string]struct{}, len(rawCandidates))
	ready := make([]singleCandidate, 0, len(rawCandidates))
	for _, cand := range rawCandidates {
		key := cand.target.Key()
		if _, watched := observatoryKeys[key]; watched {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		st := m.states[key]
		if st != nil && !st.nextAllowed.IsZero() && now.Before(st.nextAllowed) {
			continue
		}
		if !cand.needsInitial && (st == nil || st.attempts == 0) {
			lastActivity := time.Time{}
			if st != nil && !st.lastChecked.IsZero() {
				lastActivity = st.lastChecked
			}
			if cand.prev != nil && cand.prev.UpdatedAt != "" {
				if parsed, err := time.Parse(time.RFC3339, cand.prev.UpdatedAt); err == nil && parsed.After(lastActivity) {
					lastActivity = parsed
				}
			}
			if !lastActivity.IsZero() && now.Sub(lastActivity) < recheckInterval {
				continue
			}
		}
		if st == nil {
			st = &certPinHealState{}
			m.states[key] = st
		}
		st.nextAllowed = now.Add(certPinBackoffDuration(st.attempts + 1))
		ready = append(ready, cand)
		if len(ready) >= certPinMonitorBatchLimit {
			break
		}
	}
	m.mu.Unlock()

	if len(ready) == 0 {
		return
	}

	changedAny := false
	for _, cand := range ready {
		if ctx.Err() != nil {
			return
		}
		key := cand.target.Key()
		prev, _ := configure.GetCertPin(key)
		res, err := probeCertTargetSingleFlight(ctx, cand.target)
		probeTime := certPinNow()
		if err != nil {
			log.Debug("[CertPin] single-node self-heal probe failed for %s:%d: %v", cand.target.Address, cand.target.Port, err)
			m.recordBackoff(key, probeTime)
			continue
		}
		next := certPinRecordFromProbe(key, res, probeTime)
		m.recordSingleNodeChecked(key, probeTime)
		if !certPinEffectiveChanged(prev, next) {
			if prev != nil && prev.Status == configure.CertPinStatusSystemValid && next.Status == configure.CertPinStatusSystemValid && certPinNeedsProbe(prev, false, probeTime) {
				_ = configure.UpsertCertPin(next)
			}
			continue
		}
		if err := configure.UpsertCertPin(next); err != nil {
			log.Warn("[CertPin] single-node self-heal failed to save pin for %s: %v", key, err)
			m.recordBackoff(key, probeTime)
			continue
		}
		log.Info("[CertPin] single-node self-heal updated certificate pin for %s:%d (sni=%q) status=%s", cand.target.Address, cand.target.Port, cand.target.ServerName, next.Status)
		changedAny = true
	}

	if !changedAny || ctx.Err() != nil {
		return
	}

	m.reloadAfterSelfHeal()
}

func (m *certPinMonitor) recordBackoff(key string, now time.Time) {
	m.mu.Lock()
	st := m.states[key]
	if st == nil {
		st = &certPinHealState{}
		m.states[key] = st
	}
	st.attempts++
	st.nextAllowed = now.Add(certPinBackoffDuration(st.attempts))
	m.mu.Unlock()
}

func (m *certPinMonitor) recordHealed(key string, now time.Time) {
	m.mu.Lock()
	st := m.states[key]
	if st == nil {
		st = &certPinHealState{}
		m.states[key] = st
	}
	st.attempts = 0
	st.nextAllowed = now.Add(certPinBackoffDuration(1))
	st.lastChecked = now
	m.mu.Unlock()
}

func (m *certPinMonitor) recordSingleNodeChecked(key string, now time.Time) {
	m.mu.Lock()
	st := m.states[key]
	if st == nil {
		st = &certPinHealState{}
		m.states[key] = st
	}
	st.attempts = 0
	st.nextAllowed = time.Time{}
	st.lastChecked = now
	m.mu.Unlock()
}

func (m *certPinMonitor) reloadAfterSelfHeal() {
	ConfigurationMu.Lock()
	defer ConfigurationMu.Unlock()
	if !certPinIsRunningFn() {
		return
	}
	if err := certPinReloadCoreFn(); err != nil {
		log.Warn("[CertPin] failed to reload core after self-heal pin refresh: %v", err)
		return
	}
	v2ray.ApiFeed.ProductMessage("catalog_changed", nil)
}
