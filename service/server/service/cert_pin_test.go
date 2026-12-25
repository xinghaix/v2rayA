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
