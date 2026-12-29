package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/touch"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func generateCertPinTestCert(t *testing.T, cn string, serial int64) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, hex.EncodeToString(sum[:])
}

func startSelfSignedTLSProbeServer(t *testing.T, certFn func() tls.Certificate) (host string, port int) {
	t.Helper()
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := certFn()
			return &c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var p int
	_, _ = fmt.Sscanf(pStr, "%d", &p)
	return h, p
}

func TestAutoPinSettingDefaultsAndPerSubscriptionOverride(t *testing.T) {
	setupFreshSubscriptionDB(t)

	// Fresh setting defaults AutoPinSkipCertVerify to true.
	if got := configure.GetSettingNotNil().AutoPinSkipCertVerify; !got {
		t.Fatalf("default AutoPinSkipCertVerify = false, want true")
	}

	// Explicit false must survive GetSettingNotNil() despite common.FillEmpty.
	s := configure.GetSettingNotNil()
	s.AutoPinSkipCertVerify = false
	if err := configure.SetSetting(s); err != nil {
		t.Fatal(err)
	}
	if got := configure.GetSettingNotNil().AutoPinSkipCertVerify; got {
		t.Fatalf("explicit AutoPinSkipCertVerify=false was overwritten to true")
	}

	// Per-subscription override precedence: "" follows global, "on"/"off" override global.
	subFollow := &configure.SubscriptionRaw{AutoPinCert: configure.SubscriptionAutoPinFollow}
	subOn := &configure.SubscriptionRaw{AutoPinCert: configure.SubscriptionAutoPinOn}
	subOff := &configure.SubscriptionRaw{AutoPinCert: configure.SubscriptionAutoPinOff}

	globalOff := &configure.Setting{AutoPinSkipCertVerify: false}
	globalOn := &configure.Setting{AutoPinSkipCertVerify: true}
	if configure.EffectiveAutoPinCert(globalOff, subFollow) {
		t.Fatal("follow + globalOff must be false")
	}
	if !configure.EffectiveAutoPinCert(globalOff, subOn) {
		t.Fatal("on + globalOff must be true")
	}
	if configure.EffectiveAutoPinCert(globalOn, subOff) {
		t.Fatal("off + globalOn must be false")
	}
	if !configure.EffectiveAutoPinCert(globalOn, subFollow) {
		t.Fatal("follow + globalOn must be true")
	}
}

func TestAutoPinLiveSelfSignedTLSAndTemplateInjection(t *testing.T) {
	setupFreshSubscriptionDB(t)

	cert1, hash1 := generateCertPinTestCert(t, "m.ctrip.com", 101)
	cert2, hash2 := generateCertPinTestCert(t, "m.ctrip.com", 102)
	var active atomic.Pointer[tls.Certificate]
	active.Store(&cert1)
	host, port := startSelfSignedTLSProbeServer(t, func() tls.Certificate { return *active.Load() })

	trojanLink := fmt.Sprintf("trojan://pw123@%s:%d?sni=m.ctrip.com&allowInsecure=1#IEPL-1", host, port)
	obj, err := serverObj.NewFromLink("trojan", trojanLink)
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{{
		Address: "https://flower.example/sub",
		Remarks: "flower",
		Servers: []configure.ServerRaw{{ServerObj: obj}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{
		TYPE:     configure.SubscriptionServerType,
		Sub:      0,
		ID:       1,
		Outbound: configure.DefaultOutboundName,
	}); err != nil {
		t.Fatal(err)
	}

	// NewTemplateFromConnectedServers runs EnsureCertPinsHook, probes the live
	// self-signed TLS server, persists hash1 into cert_pins, and injects it.
	tmpl, err := v2ray.NewTemplateFromConnectedServers(configure.GetSettingNotNil())
	if err != nil {
		t.Fatalf("NewTemplateFromConnectedServers: %v", err)
	}
	defer tmpl.Close()

	var foundPin string
	for _, ob := range tmpl.Outbounds {
		if ob.Protocol == "trojan" {
			foundPin = ob.StreamSettings.TLSSettings.PinnedPeerCertSha256
		}
	}
	if foundPin != hash1 {
		t.Fatalf("injected trojan pinnedPeerCertSha256 = %q, want %q", foundPin, hash1)
	}

	// Touch must expose skipCertVerify=true and autoPinnedCert=hash1.
	gt := touch.GenerateTouch()
	if len(gt.Subscriptions) != 1 || len(gt.Subscriptions[0].Servers) != 1 {
		t.Fatalf("unexpected touch shape: %+v", gt.Subscriptions)
	}
	srv := gt.Subscriptions[0].Servers[0]
	if !srv.SkipCertVerify || srv.AutoPinnedCert != hash1 {
		t.Fatalf("touch server = %+v, want skipCertVerify=true autoPinnedCert=%s", srv, hash1)
	}

	// Per-subscription override "off" must suppress pin injection and touch autoPinnedCert.
	off := configure.SubscriptionAutoPinOff
	if err := ModifySubscriptionRemark(touch.Subscription{
		ID:          1,
		TYPE:        configure.SubscriptionType,
		Address:     "https://flower.example/sub",
		Remarks:     "flower",
		AutoPinCert: &off,
	}); err != nil {
		t.Fatalf("ModifySubscriptionRemark(off): %v", err)
	}
	tmplOff, err := v2ray.NewTemplateFromConnectedServers(configure.GetSettingNotNil())
	if err != nil {
		t.Fatalf("NewTemplateFromConnectedServers(off): %v", err)
	}
	defer tmplOff.Close()
	for _, ob := range tmplOff.Outbounds {
		if ob.Protocol == "trojan" && ob.StreamSettings.TLSSettings.PinnedPeerCertSha256 != "" {
			t.Fatalf("expected empty pin when subscription autoPinCert=off, got %q", ob.StreamSettings.TLSSettings.PinnedPeerCertSha256)
		}
	}
	if got := touch.GenerateTouch().Subscriptions[0].Servers[0].AutoPinnedCert; got != "" {
		t.Fatalf("expected empty touch autoPinnedCert when subscription autoPinCert=off, got %q", got)
	}

	// Re-enable ("follow global") and rotate server certificate to cert2:
	// CommitSubscriptionUpdate must re-probe connected nodes and update to hash2.
	follow := configure.SubscriptionAutoPinFollow
	if err := ModifySubscriptionRemark(touch.Subscription{
		ID:          1,
		TYPE:        configure.SubscriptionType,
		Address:     "https://flower.example/sub",
		Remarks:     "flower",
		AutoPinCert: &follow,
	}); err != nil {
		t.Fatalf("ModifySubscriptionRemark(follow): %v", err)
	}
	active.Store(&cert2)
	sub := configure.GetSubscription(0)
	plan := &PreparedSubscriptionUpdate{
		Index:      0,
		DatabaseID: sub.DatabaseID,
		Options:    SubscriptionFetchOptions{ForceOverwrite: true},
	}
	if _, err := CommitSubscriptionUpdate(plan, []serverObj.ServerObj{obj}, subscriptionMetadata{}, SubscriptionFetchResult{NodeCount: 1}, false); err != nil {
		t.Fatalf("CommitSubscriptionUpdate: %v", err)
	}
	if got := touch.GenerateTouch().Subscriptions[0].Servers[0].AutoPinnedCert; got != hash2 {
		t.Fatalf("after subscription update with rotated cert, autoPinnedCert = %q, want %q", got, hash2)
	}
}

func TestCertPinSystemValidDoesNotInjectPin(t *testing.T) {
	setupFreshSubscriptionDB(t)

	prevProbe := probeCertTargetFn
	t.Cleanup(func() { probeCertTargetFn = prevProbe })
	probeCertTargetFn = func(_ context.Context, _ serverObj.CertPinTarget) (*CertProbeResult, error) {
		return &CertProbeResult{
			LeafSHA256:  strings.Repeat("a", 64),
			ChainSHA256: strings.Repeat("a", 64),
			SystemValid: true,
		}, nil
	}

	obj, err := serverObj.NewFromLink("trojan", "trojan://pw@valid.example.com:443?sni=valid.example.com&allowInsecure=1#valid")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}

	tmpl, err := v2ray.NewTemplateFromConnectedServers(configure.GetSettingNotNil())
	if err != nil {
		t.Fatal(err)
	}
	defer tmpl.Close()

	for _, ob := range tmpl.Outbounds {
		if ob.Protocol == "trojan" && ob.StreamSettings.TLSSettings.PinnedPeerCertSha256 != "" {
			t.Fatalf("systemValid cert should not inject pin, got %q", ob.StreamSettings.TLSSettings.PinnedPeerCertSha256)
		}
	}
	target, _ := serverObj.ShouldAutoPin(obj)
	rec, ok := configure.GetCertPin(target.Key())
	if !ok || rec.Status != configure.CertPinStatusSystemValid || rec.SHA256 != "" {
		t.Fatalf("stored cert_pins record = %+v (ok=%v), want system_valid with empty sha256", rec, ok)
	}
}

func TestCertPinMonitorSelfHealsRotatedCertWithExponentialBackoffAndReset(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origProbe := probeCertTargetFn
	origReload := certPinReloadCoreFn
	origRunning := certPinIsRunningFn
	origNow := certPinNow
	origSchedule := certPinBackoffSchedule
	t.Cleanup(func() {
		probeCertTargetFn = origProbe
		certPinReloadCoreFn = origReload
		certPinIsRunningFn = origRunning
		certPinNow = origNow
		certPinBackoffSchedule = origSchedule
	})

	const hash1 = "1111111111111111111111111111111111111111111111111111111111111111"
	const hash2 = "2222222222222222222222222222222222222222222222222222222222222222"
	const hash3 = "3333333333333333333333333333333333333333333333333333333333333333"
	const hash4 = "4444444444444444444444444444444444444444444444444444444444444444"

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	certPinNow = func() time.Time { return now }
	certPinBackoffSchedule = []time.Duration{
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
		60 * time.Minute,
	}
	certPinIsRunningFn = func() bool { return true }

	currentHash := hash1
	probeCalls := 0
	probeCertTargetFn = func(_ context.Context, _ serverObj.CertPinTarget) (*CertProbeResult, error) {
		probeCalls++
		return &CertProbeResult{LeafSHA256: currentHash, ChainSHA256: currentHash, SystemValid: false}, nil
	}
	reloadCalls := 0
	certPinReloadCoreFn = func() error {
		reloadCalls++
		return nil
	}

	obj, err := serverObj.NewFromLink("trojan", "trojan://pw@rot.example.com:10151?sni=m.ctrip.com&allowInsecure=1#rot")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
		t.Fatal(err)
	}
	ref := configure.NodeRef{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"}
	if err := configure.AddConnect(ref); err != nil {
		t.Fatal(err)
	}
	target, _ := serverObj.ShouldAutoPin(obj)
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey: target.Key(),
		SHA256: hash1,
		Status: configure.CertPinStatusPinned,
	}); err != nil {
		t.Fatal(err)
	}

	mon := newCertPinMonitor()
	deadBatch := []v2ray.OutboundStatus{{
		Alive:       false,
		LastTryTime: now.Unix(),
		Which:       &configure.Which{NodeRef: ref},
	}}

	// 1. First dead status with unchanged cert probes immediately and schedules 1m backoff.
	mon.handleBatch(context.Background(), deadBatch)
	if probeCalls != 1 || reloadCalls != 0 {
		t.Fatalf("attempt 1: probeCalls=%d reloadCalls=%d, want 1/0", probeCalls, reloadCalls)
	}

	// 2. Verify exponential progression: 1m -> 2m -> 5m -> 15m -> 30m -> 60m -> 60m (capped).
	steps := []time.Duration{
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
		60 * time.Minute,
		60 * time.Minute,
	}
	for i, wait := range steps {
		wantBefore := probeCalls
		now = now.Add(wait - time.Second)
		mon.handleBatch(context.Background(), deadBatch)
		if probeCalls != wantBefore {
			t.Fatalf("step %d before %v: probeCalls=%d, want %d", i+1, wait, probeCalls, wantBefore)
		}
		now = now.Add(time.Second)
		mon.handleBatch(context.Background(), deadBatch)
		if probeCalls != wantBefore+1 {
			t.Fatalf("step %d at %v: probeCalls=%d, want %d", i+1, wait, probeCalls, wantBefore+1)
		}
	}
	if reloadCalls != 0 {
		t.Fatalf("unchanged dead node should never reload core, got %d", reloadCalls)
	}

	// 3. After backoff expires and cert rotates to hash2: probes, updates DB, reloads core, resets attempt count.
	now = now.Add(60 * time.Minute)
	currentHash = hash2
	beforeHeal := probeCalls
	mon.handleBatch(context.Background(), deadBatch)
	if probeCalls != beforeHeal+1 || reloadCalls != 1 {
		t.Fatalf("after backoff rotation: probeCalls=%d reloadCalls=%d, want %d/1", probeCalls, reloadCalls, beforeHeal+1)
	}
	if rec, ok := configure.GetCertPin(target.Key()); !ok || rec.SHA256 != hash2 {
		t.Fatalf("stored pin = %+v, want %s", rec, hash2)
	}

	// 4. Alive status clears backoff completely so an immediate subsequent rotation heals right away.
	mon.handleBatch(context.Background(), []v2ray.OutboundStatus{{
		Alive:       true,
		LastTryTime: now.Unix(),
		Which:       &configure.Which{NodeRef: ref},
	}})
	currentHash = hash3
	mon.handleBatch(context.Background(), deadBatch)
	if probeCalls != beforeHeal+2 || reloadCalls != 2 {
		t.Fatalf("after alive reset + rotation: probeCalls=%d reloadCalls=%d, want %d/2", probeCalls, reloadCalls, beforeHeal+2)
	}
	if rec, ok := configure.GetCertPin(target.Key()); !ok || rec.SHA256 != hash3 {
		t.Fatalf("stored pin = %+v, want %s", rec, hash3)
	}

	// 5. Explicit resetKeys (used by manual refresh / subscription update) also clears backoff immediately.
	mon.resetKeys(target.Key())
	currentHash = hash4
	mon.handleBatch(context.Background(), deadBatch)
	if probeCalls != beforeHeal+3 || reloadCalls != 3 {
		t.Fatalf("after explicit reset + rotation: probeCalls=%d reloadCalls=%d, want %d/3", probeCalls, reloadCalls, beforeHeal+3)
	}
	if rec, ok := configure.GetCertPin(target.Key()); !ok || rec.SHA256 != hash4 {
		t.Fatalf("stored pin = %+v, want %s", rec, hash4)
	}
}

func TestCertPinMonitorSingleNodeGroupSelfHealAndBackoff(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origProbe := probeCertTargetFn
	origReload := certPinReloadCoreFn
	origRunning := certPinIsRunningFn
	origNow := certPinNow
	origSchedule := certPinBackoffSchedule
	origRecheck := certPinSingleNodeRecheck
	t.Cleanup(func() {
		probeCertTargetFn = origProbe
		certPinReloadCoreFn = origReload
		certPinIsRunningFn = origRunning
		certPinNow = origNow
		certPinBackoffSchedule = origSchedule
		certPinSingleNodeRecheck = origRecheck
	})

	const hash1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const hash2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	certPinNow = func() time.Time { return now }
	certPinBackoffSchedule = []time.Duration{1 * time.Minute, 2 * time.Minute, 5 * time.Minute}
	certPinSingleNodeRecheck = 10 * time.Minute
	certPinIsRunningFn = func() bool { return true }

	// Set up a single-node group ("single-grp") and a 2-node group ("multi-grp").
	singleObj, err := serverObj.NewFromLink("trojan", "trojan://pw@single.example.com:443?sni=m.ctrip.com&allowInsecure=1#single")
	if err != nil {
		t.Fatal(err)
	}
	multiObj1, err := serverObj.NewFromLink("trojan", "trojan://pw@multi1.example.com:443?sni=m.ctrip.com&allowInsecure=1#multi1")
	if err != nil {
		t.Fatal(err)
	}
	multiObj2, err := serverObj.NewFromLink("trojan", "trojan://pw@multi2.example.com:443?sni=m.ctrip.com&allowInsecure=1#multi2")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{
		{ServerObj: singleObj},
		{ServerObj: multiObj1},
		{ServerObj: multiObj2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddOutbound("single-grp"); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddOutbound("multi-grp"); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []configure.NodeRef{
		{TYPE: configure.ServerType, ID: 1, Outbound: "single-grp"},
		{TYPE: configure.ServerType, ID: 2, Outbound: "multi-grp"},
		{TYPE: configure.ServerType, ID: 3, Outbound: "multi-grp"},
	} {
		if err := configure.AddConnect(ref); err != nil {
			t.Fatal(err)
		}
	}

	singleTarget, _ := serverObj.ShouldAutoPin(singleObj)
	probeHash := hash1
	var probeErr error
	probedHosts := make(map[string]int)
	probeCertTargetFn = func(_ context.Context, target serverObj.CertPinTarget) (*CertProbeResult, error) {
		probedHosts[target.Address]++
		if probeErr != nil {
			return nil, probeErr
		}
		return &CertProbeResult{LeafSHA256: probeHash, ChainSHA256: probeHash, SystemValid: false}, nil
	}
	reloadCalls := 0
	certPinReloadCoreFn = func() error {
		reloadCalls++
		return nil
	}

	mon := newCertPinMonitor()

	// 1. Missing initial pin (e.g. startup probe failed): healed on first tick; multi-node group skipped.
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 1 || probedHosts["multi1.example.com"] != 0 || probedHosts["multi2.example.com"] != 0 {
		t.Fatalf("probedHosts = %+v, want only single.example.com=1", probedHosts)
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1", reloadCalls)
	}
	if rec, ok := configure.GetCertPin(singleTarget.Key()); !ok || rec.SHA256 != hash1 {
		t.Fatalf("stored single-node pin = %+v, want %s", rec, hash1)
	}

	// 2. Within recheck interval (10m): no redundant probe.
	now = now.Add(9 * time.Minute)
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 1 {
		t.Fatalf("re-probed too early: %+v", probedHosts)
	}

	// 3. After 10m with rotated cert (hash2): heals automatically and reloads core.
	now = now.Add(1 * time.Minute)
	probeHash = hash2
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 2 || reloadCalls != 2 {
		t.Fatalf("after 10m rotation: probes=%d reloads=%d, want 2/2", probedHosts["single.example.com"], reloadCalls)
	}
	if rec, ok := configure.GetCertPin(singleTarget.Key()); !ok || rec.SHA256 != hash2 {
		t.Fatalf("rotated single-node pin = %+v, want %s", rec, hash2)
	}

	// 4. Probe failure on next scheduled check triggers exponential backoff (1m -> 2m -> 5m), not 10m wait.
	now = now.Add(10 * time.Minute)
	probeErr = errors.New("dial timeout")
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 3 {
		t.Fatalf("expected failure probe #3, got %d", probedHosts["single.example.com"])
	}
	now = now.Add(59 * time.Second)
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 3 {
		t.Fatalf("retried before 1m backoff: %d", probedHosts["single.example.com"])
	}
	now = now.Add(time.Second)
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 4 {
		t.Fatalf("expected retry at 1m backoff, got %d", probedHosts["single.example.com"])
	}
	now = now.Add(119 * time.Second)
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 4 {
		t.Fatalf("retried before 2m backoff: %d", probedHosts["single.example.com"])
	}
	now = now.Add(time.Second)
	probeErr = nil
	mon.checkSingleNodeGroups(context.Background())
	if probedHosts["single.example.com"] != 5 || reloadCalls != 2 {
		t.Fatalf("expected recovery probe at 2m without reload (unchanged pin): probes=%d reloads=%d", probedHosts["single.example.com"], reloadCalls)
	}
}

func TestRefreshNodeCertPinRejectsDisabledSubscription(t *testing.T) {
	setupFreshSubscriptionDB(t)

	obj, err := serverObj.NewFromLink("trojan", "trojan://pw@dis.example.com:443?sni=m.ctrip.com&allowInsecure=1#dis")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{{
		Address:  "https://dis.example/sub",
		Disabled: true,
		Servers:  []configure.ServerRaw{{ServerObj: obj}},
	}}); err != nil {
		t.Fatal(err)
	}

	_, err = RefreshNodeCertPin(context.Background(), configure.NodeRef{
		TYPE: configure.SubscriptionServerType,
		Sub:  0,
		ID:   1,
	})
	var coded *common.CodedError
	if !errors.As(err, &coded) || coded.Code != "SUBSCRIPTION_DISABLED" {
		t.Fatalf("expected SUBSCRIPTION_DISABLED, got %v", err)
	}

	// ProbeEndpointCertPin rejects invalid port cleanly.
	if _, err := ProbeEndpointCertPin(context.Background(), serverObj.CertPinTarget{
		Network: "tcp",
		Address: "example.com",
		Port:    0,
	}); err == nil {
		t.Fatal("expected error for port 0")
	}

	// Verify DB schema created cert_pins table cleanly.
	if _, err := db.CertPinList(); err != nil {
		t.Fatalf("CertPinList failed: %v", err)
	}
}

func TestCertPinMonitorHealsBurstObserverZeroLastTryTime(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origProbe := probeCertTargetFn
	origReload := certPinReloadCoreFn
	origRunning := certPinIsRunningFn
	origTmpl := certPinRunningTemplateFn
	origNow := certPinNow
	t.Cleanup(func() {
		probeCertTargetFn = origProbe
		certPinReloadCoreFn = origReload
		certPinIsRunningFn = origRunning
		certPinRunningTemplateFn = origTmpl
		certPinNow = origNow
	})

	const hash1 = "1010101010101010101010101010101010101010101010101010101010101010"
	const hash2 = "2020202020202020202020202020202020202020202020202020202020202020"

	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	certPinNow = func() time.Time { return now }
	certPinIsRunningFn = func() bool { return true }
	certPinRunningTemplateFn = func() *v2ray.Template { return nil }

	probeCalls := 0
	probeCertTargetFn = func(_ context.Context, _ serverObj.CertPinTarget) (*CertProbeResult, error) {
		probeCalls++
		return &CertProbeResult{LeafSHA256: hash2, ChainSHA256: hash2, SystemValid: false}, nil
	}
	reloadCalls := 0
	certPinReloadCoreFn = func() error {
		reloadCalls++
		return nil
	}

	obj, err := serverObj.NewFromLink("trojan", "trojan://pw@iepl-jp.example.com:10151?sni=m.ctrip.com&allowInsecure=1#IEPL-JP-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
		t.Fatal(err)
	}
	ref := configure.NodeRef{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"}
	if err := configure.AddConnect(ref); err != nil {
		t.Fatal(err)
	}
	target, _ := serverObj.ShouldAutoPin(obj)
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey: target.Key(),
		SHA256: hash1,
		Status: configure.CertPinStatusPinned,
	}); err != nil {
		t.Fatal(err)
	}

	mon := newCertPinMonitor()

	// Unprobed/expired burst entry (LastTryTime=0, ProbeAll=0, ProbeFail=0) must NOT trigger probing.
	mon.handleBatch(context.Background(), []v2ray.OutboundStatus{{
		Alive:       false,
		LastTryTime: 0,
		ProbeAll:    0,
		ProbeFail:   0,
		Which:       &configure.Which{NodeRef: ref},
	}})
	if probeCalls != 0 || reloadCalls != 0 {
		t.Fatalf("expired/unprobed batch triggered probe=%d reload=%d, want 0/0", probeCalls, reloadCalls)
	}

	// Real xray-core burst observer failure: LastTryTime=0 with ProbeAll=3, ProbeFail=3 MUST auto-heal immediately.
	mon.handleBatch(context.Background(), []v2ray.OutboundStatus{{
		Alive:       false,
		LastTryTime: 0,
		ProbeAll:    3,
		ProbeFail:   3,
		Which:       &configure.Which{NodeRef: ref},
	}})
	if probeCalls != 1 || reloadCalls != 1 {
		t.Fatalf("burst dead batch: probeCalls=%d reloadCalls=%d, want 1/1", probeCalls, reloadCalls)
	}
	if rec, ok := configure.GetCertPin(target.Key()); !ok || rec.SHA256 != hash2 {
		t.Fatalf("stored pin after burst self-heal = %+v, want %s", rec, hash2)
	}
}

func TestCertPinMonitorDetectsRunningCorePinDrift(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origProbe := probeCertTargetFn
	origReload := certPinReloadCoreFn
	origRunning := certPinIsRunningFn
	origTmpl := certPinRunningTemplateFn
	origNow := certPinNow
	t.Cleanup(func() {
		probeCertTargetFn = origProbe
		certPinReloadCoreFn = origReload
		certPinIsRunningFn = origRunning
		certPinRunningTemplateFn = origTmpl
		certPinNow = origNow
	})

	const hash1 = "3131313131313131313131313131313131313131313131313131313131313131"
	const hash2 = "4242424242424242424242424242424242424242424242424242424242424242"

	now := time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC)
	certPinNow = func() time.Time { return now }
	certPinIsRunningFn = func() bool { return true }

	obj, err := serverObj.NewFromLink("trojan", "trojan://pw@drift.example.com:443?sni=m.ctrip.com&allowInsecure=1#drift")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
		t.Fatal(err)
	}
	ref := configure.NodeRef{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"}
	if err := configure.AddConnect(ref); err != nil {
		t.Fatal(err)
	}
	target, _ := serverObj.ShouldAutoPin(obj)
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey: target.Key(),
		SHA256: hash1,
		Status: configure.CertPinStatusPinned,
	}); err != nil {
		t.Fatal(err)
	}

	// Build a template with hash1 baked in (representing the running core).
	cfg := configure.NewSetting()
	cfg.DnsMode = configure.DnsModeOff
	runningTmpl, err := v2ray.NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runningTmpl.Close()
	certPinRunningTemplateFn = func() *v2ray.Template { return runningTmpl }

	// Simulate SQLite already updated to hash2 (e.g. via TestHttpLatency or after a failed reload)
	// while the running core still holds hash1.
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey: target.Key(),
		SHA256: hash2,
		Status: configure.CertPinStatusPinned,
	}); err != nil {
		t.Fatal(err)
	}

	probeCertTargetFn = func(_ context.Context, _ serverObj.CertPinTarget) (*CertProbeResult, error) {
		return &CertProbeResult{LeafSHA256: hash2, ChainSHA256: hash2, SystemValid: false}, nil
	}
	reloadCalls := 0
	certPinReloadCoreFn = func() error {
		reloadCalls++
		return nil
	}

	mon := newCertPinMonitor()
	mon.handleBatch(context.Background(), []v2ray.OutboundStatus{{
		Alive:     false,
		ProbeAll:  3,
		ProbeFail: 3,
		Which:     &configure.Which{NodeRef: ref},
	}})
	if reloadCalls != 1 {
		t.Fatalf("expected running-core drift reload=1, got %d", reloadCalls)
	}

	// Once running template also has hash2, an unchanged dead node must NOT reload again.
	reloadedTmpl, err := v2ray.NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reloadedTmpl.Close()
	certPinRunningTemplateFn = func() *v2ray.Template { return reloadedTmpl }
	mon.resetKeys(target.Key())

	mon.handleBatch(context.Background(), []v2ray.OutboundStatus{{
		Alive:     false,
		ProbeAll:  3,
		ProbeFail: 3,
		Which:     &configure.Which{NodeRef: ref},
	}})
	if reloadCalls != 1 {
		t.Fatalf("expected no reload when running template already matches hash2, got %d", reloadCalls)
	}
}

func TestCertPinMonitorPinnedMultiNodeGroupCoveredBySingleNodeTicker(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origProbe := probeCertTargetFn
	origReload := certPinReloadCoreFn
	origRunning := certPinIsRunningFn
	origTmpl := certPinRunningTemplateFn
	origNow := certPinNow
	origRecheck := certPinSingleNodeRecheck
	t.Cleanup(func() {
		probeCertTargetFn = origProbe
		certPinReloadCoreFn = origReload
		certPinIsRunningFn = origRunning
		certPinRunningTemplateFn = origTmpl
		certPinNow = origNow
		certPinSingleNodeRecheck = origRecheck
	})

	const hash1 = "5151515151515151515151515151515151515151515151515151515151515151"
	const hash2 = "6262626262626262626262626262626262626262626262626262626262626262"

	now := time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC)
	certPinNow = func() time.Time { return now }
	certPinIsRunningFn = func() bool { return true }
	certPinRunningTemplateFn = func() *v2ray.Template { return nil }
	certPinSingleNodeRecheck = 10 * time.Minute

	ieplObj, err := serverObj.NewFromLink("trojan", "trojan://pw@pinned-iepl.example.com:443?sni=m.ctrip.com&allowInsecure=1#pinned-iepl")
	if err != nil {
		t.Fatal(err)
	}
	otherObj, err := serverObj.NewFromLink("trojan", "trojan://pw@other.example.com:443?sni=m.ctrip.com&allowInsecure=1#other")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: ieplObj}, {ServerObj: otherObj}}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddOutbound("PROXY-JP"); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []configure.NodeRef{
		{TYPE: configure.ServerType, ID: 1, Outbound: "PROXY-JP"},
		{TYPE: configure.ServerType, ID: 2, Outbound: "PROXY-JP"},
	} {
		if err := configure.AddConnect(ref); err != nil {
			t.Fatal(err)
		}
	}
	// Pin ieplObj inside the 2-member PROXY-JP group -> no Observatory runs for PROXY-JP.
	outSetting := configure.GetOutboundSetting("PROXY-JP")
	outSetting.Selected = ieplObj.ExportToURL()
	if err := configure.SetOutboundSetting("PROXY-JP", outSetting); err != nil {
		t.Fatal(err)
	}

	target, _ := serverObj.ShouldAutoPin(ieplObj)
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey:    target.Key(),
		SHA256:    hash1,
		Status:    configure.CertPinStatusPinned,
		UpdatedAt: now.Add(-15 * time.Minute).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	probed := make(map[string]int)
	probeCertTargetFn = func(_ context.Context, tgt serverObj.CertPinTarget) (*CertProbeResult, error) {
		probed[tgt.Address]++
		return &CertProbeResult{LeafSHA256: hash2, ChainSHA256: hash2, SystemValid: false}, nil
	}
	reloadCalls := 0
	certPinReloadCoreFn = func() error {
		reloadCalls++
		return nil
	}

	mon := newCertPinMonitor()
	mon.checkSingleNodeGroups(context.Background())
	if probed["pinned-iepl.example.com"] != 1 || probed["other.example.com"] != 0 || reloadCalls != 1 {
		t.Fatalf("pinned multi-node group check: probed=%+v reloadCalls=%d, want only pinned-iepl=1 reload=1", probed, reloadCalls)
	}
	if rec, ok := configure.GetCertPin(target.Key()); !ok || rec.SHA256 != hash2 {
		t.Fatalf("stored pin = %+v, want %s", rec, hash2)
	}
}

func TestCertPinNeedsProbeReprobesExpiredNotAfterOnce(t *testing.T) {
	notAfter := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	rec := &configure.CertPinRecord{
		Status:    configure.CertPinStatusPinned,
		SHA256:    strings.Repeat("a", 64),
		NotAfter:  notAfter.Format(time.RFC3339),
		UpdatedAt: notAfter.Add(-24 * time.Hour).Format(time.RFC3339),
	}
	// Still valid before NotAfter.
	if certPinNeedsProbe(rec, false, notAfter.Add(-time.Minute)) {
		t.Fatal("valid pinned cert must not need probe before NotAfter")
	}
	// Expired since UpdatedAt: must re-probe.
	if !certPinNeedsProbe(rec, false, notAfter.Add(time.Minute)) {
		t.Fatal("pinned cert that expired after UpdatedAt must trigger re-probe")
	}
	// If already re-probed after expiry (UpdatedAt >= NotAfter), do not spin re-probing.
	rec.UpdatedAt = notAfter.Add(time.Minute).Format(time.RFC3339)
	if certPinNeedsProbe(rec, false, notAfter.Add(2*time.Minute)) {
		t.Fatal("already-reprobed expired cert must not spin re-probing")
	}
}

func TestCertPinMonitorConnectedReloadHandler(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origReload := certPinReloadCoreFn
	origRunning := certPinIsRunningFn
	origTmpl := certPinRunningTemplateFn
	t.Cleanup(func() {
		certPinReloadCoreFn = origReload
		certPinIsRunningFn = origRunning
		certPinRunningTemplateFn = origTmpl
	})

	const hash1 = "7171717171717171717171717171717171717171717171717171717171717171"
	const hash2 = "8282828282828282828282828282828282828282828282828282828282828282"

	obj, err := serverObj.NewFromLink("trojan", "trojan://pw@lat-heal.example.com:443?sni=m.ctrip.com&allowInsecure=1#lat-heal")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	target, _ := serverObj.ShouldAutoPin(obj)
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey: target.Key(),
		SHA256: hash1,
		Status: configure.CertPinStatusPinned,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := configure.NewSetting()
	cfg.DnsMode = configure.DnsModeOff
	runningTmpl, err := v2ray.NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runningTmpl.Close()

	certPinIsRunningFn = func() bool { return true }
	certPinRunningTemplateFn = func() *v2ray.Template { return runningTmpl }
	reloadCalls := 0
	certPinReloadCoreFn = func() error {
		reloadCalls++
		return nil
	}

	mon := newCertPinMonitor()
	// DB still matches running template -> no reload.
	mon.requestConnectedReload(target.Key())
	mon.handleConnectedReload(context.Background())
	if reloadCalls != 0 {
		t.Fatalf("expected no reload when DB matches running template, got %d", reloadCalls)
	}

	// DB updated to hash2 while running template has hash1 -> reloads once.
	if err := configure.UpsertCertPin(configure.CertPinRecord{
		PinKey: target.Key(),
		SHA256: hash2,
		Status: configure.CertPinStatusPinned,
	}); err != nil {
		t.Fatal(err)
	}
	mon.requestConnectedReload(target.Key())
	mon.handleConnectedReload(context.Background())
	if reloadCalls != 1 {
		t.Fatalf("expected 1 reload when connected node pin drifted, got %d", reloadCalls)
	}
}

func TestCertPinCheckSingleNodeGroupsSkipsDBWhenNoUnobservedCandidates(t *testing.T) {
	setupFreshSubscriptionDB(t)

	origRunning := certPinIsRunningFn
	origTmpl := certPinRunningTemplateFn
	t.Cleanup(func() {
		certPinIsRunningFn = origRunning
		certPinRunningTemplateFn = origTmpl
	})

	assertSkipsLockAndDB := func(name string, tmpl *v2ray.Template) {
		t.Helper()
		certPinIsRunningFn = func() bool { return true }
		certPinRunningTemplateFn = func() *v2ray.Template { return tmpl }
		mon := newCertPinMonitor()

		// Holding ConfigurationMu while invoking checkSingleNodeGroups proves
		// the fast path returns before acquiring ConfigurationMu or touching SQLite.
		ConfigurationMu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			mon.checkSingleNodeGroups(context.Background())
		}()
		select {
		case <-done:
			ConfigurationMu.Unlock()
		case <-time.After(300 * time.Millisecond):
			ConfigurationMu.Unlock()
			<-done
			t.Fatalf("%s: checkSingleNodeGroups blocked on ConfigurationMu instead of short-circuiting", name)
		}
	}

	// 1. Standard node without allowInsecure -> zero auto-pin candidates.
	normalObj, err := serverObj.NewFromLink("trojan", "trojan://pw@normal.example.com:443?sni=normal.example.com#normal")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: normalObj}}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	cfg := configure.NewSetting()
	cfg.DnsMode = configure.DnsModeOff
	tmplNormal, err := v2ray.NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tmplNormal.Close()
	if tmplNormal.HasAutoPinCandidates() || tmplNormal.HasUnobservedAutoPinCandidates() {
		t.Fatalf("normal node template reported auto-pin candidates: has=%v unobserved=%v",
			tmplNormal.HasAutoPinCandidates(), tmplNormal.HasUnobservedAutoPinCandidates())
	}
	assertSkipsLockAndDB("no-candidates", tmplNormal)

	// 2. Multi-node MultiObservatory group with allowInsecure nodes -> handled by Observatory, not single-node ticker.
	insec1, err := serverObj.NewFromLink("trojan", "trojan://pw@obs1.example.com:443?sni=m.ctrip.com&allowInsecure=1#obs1")
	if err != nil {
		t.Fatal(err)
	}
	insec2, err := serverObj.NewFromLink("trojan", "trojan://pw@obs2.example.com:443?sni=m.ctrip.com&allowInsecure=1#obs2")
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: insec1}, {ServerObj: insec2}}); err != nil {
		t.Fatal(err)
	}
	if err := configure.ClearConnects("proxy"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{2, 3} {
		if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: id, Outbound: "proxy"}); err != nil {
			t.Fatal(err)
		}
	}
	tmplObserved, err := v2ray.NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tmplObserved.Close()
	if !tmplObserved.HasAutoPinCandidates() {
		t.Fatal("multi-node allowInsecure group must report HasAutoPinCandidates=true")
	}
	if !tmplObserved.HasObservedGroup("proxy") {
		t.Fatal("multi-node group must have MultiObservatory configured")
	}
	if tmplObserved.HasUnobservedAutoPinCandidates() {
		t.Fatal("all-observed multi-node allowInsecure group must report HasUnobservedAutoPinCandidates=false")
	}
	assertSkipsLockAndDB("all-observed-multi-node", tmplObserved)

	// 3. Single-node allowInsecure group -> must NOT skip (HasUnobservedAutoPinCandidates=true).
	if err := configure.ClearConnects("proxy"); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 2, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	tmplSingle, err := v2ray.NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tmplSingle.Close()
	if !tmplSingle.HasUnobservedAutoPinCandidates() {
		t.Fatal("single-node allowInsecure group must report HasUnobservedAutoPinCandidates=true")
	}
}

