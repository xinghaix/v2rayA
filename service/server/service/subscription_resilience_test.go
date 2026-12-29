package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/touch"
)

func TestSubscription403UAFallbackAndPersistence(t *testing.T) {
	resetSubscription(t)
	setting := configure.GetSettingNotNil()
	setting.ProxyModeWhenSubscribe = configure.ProxyModeDirect
	setting.SubscriptionUserAgent = ""
	setting.SubscriptionAutoRetryUA = true
	if err := configure.SetSetting(setting); err != nil {
		t.Fatal(err)
	}

	var seenUAs []string
	clashYAML := `proxies:
  - {name: HK-01, type: trojan, server: hk.example.test, port: 443, password: pw1, sni: hk.example.test}
  - {name: JP-01, type: trojan, server: jp.example.test, port: 443, password: pw2, sni: jp.example.test}
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUAs = append(seenUAs, r.UserAgent())
		if strings.Contains(strings.ToLower(r.UserAgent()), "v2raya") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, "<html>Cloudflare 403</html>")
			return
		}
		_, _ = fmt.Fprint(w, clashYAML)
	}))
	defer srv.Close()

	origDirect := directSubscriptionClient
	directSubscriptionClient = func() *http.Client { return srv.Client() }
	t.Cleanup(func() { directSubscriptionClient = origDirect })

	res, err := ImportSubscriptionDetailed(srv.URL, SubscriptionFetchOptions{Remarks: "CF-Airport"})
	if err != nil {
		t.Fatalf("ImportSubscriptionDetailed failed: %v", err)
	}
	if !res.UAFallbackUsed || res.UserAgentUsed != configure.SubscriptionUAClashMeta || res.NodeCount != 2 {
		t.Fatalf("unexpected fetch result: %+v", res)
	}
	if len(seenUAs) != 2 || !strings.Contains(seenUAs[0], "v2rayA/") || seenUAs[1] != clashMetaUA {
		t.Fatalf("unexpected UA sequence on import: %v", seenUAs)
	}

	idx := configure.GetLenSubscriptions() - 1
	sub := configure.GetSubscription(idx)
	if sub.UserAgent != configure.SubscriptionUAClashMeta || sub.Remarks != "CF-Airport" {
		t.Fatalf("expected persisted clash_meta UA and remarks, got %+v", sub)
	}

	// Next update must hit 200 on the very first request using the persisted UA.
	seenUAs = nil
	res2, err := UpdateSubscriptionDetailed(idx, false, SubscriptionFetchOptions{})
	if err != nil {
		t.Fatalf("UpdateSubscriptionDetailed failed: %v", err)
	}
	if res2.UAFallbackUsed || len(seenUAs) != 1 || seenUAs[0] != clashMetaUA {
		t.Fatalf("expected single clash.meta request, got res=%+v uas=%v", res2, seenUAs)
	}

	// Disabling auto UA retry must surface HTTP 403 directly for default UA.
	setting.SubscriptionAutoRetryUA = false
	if err := configure.SetSetting(setting); err != nil {
		t.Fatal(err)
	}
	seenUAs = nil
	if _, err := ImportSubscriptionDetailed(srv.URL, SubscriptionFetchOptions{}); err == nil {
		t.Fatal("expected 403 error when SubscriptionAutoRetryUA is disabled")
	}
	if len(seenUAs) != 1 {
		t.Fatalf("expected 1 attempt when auto UA retry disabled, got %v", seenUAs)
	}
}

func TestSubscriptionDualRouteFallback(t *testing.T) {
	resetSubscription(t)
	body := base64.StdEncoding.EncodeToString([]byte("http-proxy://127.0.0.1:1234#node-ok"))
	okClient := &http.Client{Transport: subscriptionRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	failClient := func(msg string) *http.Client {
		return &http.Client{Transport: subscriptionRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, errors.New(msg)
		})}
	}

	origDirect := directSubscriptionClient
	origProxy := proxySubscriptionClient
	origAvail := proxyRouteAvailable
	t.Cleanup(func() {
		directSubscriptionClient = origDirect
		proxySubscriptionClient = origProxy
		proxyRouteAvailable = origAvail
	})

	t.Run("auto_proxy falls back to direct", func(t *testing.T) {
		proxyRouteAvailable = func() bool { return true }
		proxySubscriptionClient = func() (*http.Client, error) { return failClient("proxy down"), nil }
		directSubscriptionClient = func() *http.Client { return okClient }
		nodes, _, res, err := fetchSubscriptionWithPlan(context.Background(), "https://sub.example/feed", SubscriptionFetchOptions{
			FetchMode: string(configure.ProxyModeAutoProxy),
		}, "", 20*time.Second)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("err=%v nodes=%d", err, len(nodes))
		}
		if res.Route != "direct" || !res.FallbackUsed {
			t.Fatalf("expected direct fallback, got %+v", res)
		}
	})

	t.Run("auto_direct falls back to proxy", func(t *testing.T) {
		proxyRouteAvailable = func() bool { return true }
		directSubscriptionClient = func() *http.Client { return failClient("gfw blocked") }
		proxySubscriptionClient = func() (*http.Client, error) { return okClient, nil }
		nodes, _, res, err := fetchSubscriptionWithPlan(context.Background(), "https://sub.example/feed", SubscriptionFetchOptions{
			FetchMode: string(configure.ProxyModeAutoDirect),
		}, "", 20*time.Second)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("err=%v nodes=%d", err, len(nodes))
		}
		if res.Route != "proxy" || !res.FallbackUsed {
			t.Fatalf("expected proxy fallback, got %+v", res)
		}
	})

	t.Run("auto_proxy skips unavailable proxy cleanly", func(t *testing.T) {
		var proxyCalls atomic.Int32
		proxyRouteAvailable = func() bool { return false }
		proxySubscriptionClient = func() (*http.Client, error) {
			proxyCalls.Add(1)
			return failClient("should not be called"), nil
		}
		directSubscriptionClient = func() *http.Client { return okClient }
		_, _, res, err := fetchSubscriptionWithPlan(context.Background(), "https://sub.example/feed", SubscriptionFetchOptions{
			FetchMode: string(configure.ProxyModeAutoProxy),
		}, "", 20*time.Second)
		if err != nil || proxyCalls.Load() != 0 || res.Route != "direct" || res.FallbackUsed {
			t.Fatalf("err=%v proxyCalls=%d res=%+v", err, proxyCalls.Load(), res)
		}
	})

	t.Run("both routes fail reports both causes", func(t *testing.T) {
		proxyRouteAvailable = func() bool { return true }
		proxySubscriptionClient = func() (*http.Client, error) { return failClient("socks refused"), nil }
		directSubscriptionClient = func() *http.Client { return failClient("dns timeout") }
		_, _, _, err := fetchSubscriptionWithPlan(context.Background(), "https://sub.example/feed", SubscriptionFetchOptions{
			FetchMode: string(configure.ProxyModeAutoProxy),
		}, "", 20*time.Second)
		if err == nil || !strings.Contains(err.Error(), "proxy:") || !strings.Contains(err.Error(), "direct:") {
			t.Fatalf("expected combined route error, got %v", err)
		}
	})
}

func TestSubscriptionSuspiciousGuardSnapshotsAndRollback(t *testing.T) {
	old := resetSubscription(t)
	servers := make([]configure.ServerRaw, 0, 6)
	for i := 1; i <= 6; i++ {
		servers = append(servers, configure.ServerRaw{ServerObj: namedTestServer(t, 10000+i, fmt.Sprintf("HK-%02d", i))})
	}
	old.Servers = servers
	if err := configure.SetSubscription(0, old); err != nil {
		t.Fatal(err)
	}

	expiredBody := "http-proxy://127.0.0.1:443#订阅已过期，请前往官网重新开启"
	var payload atomic.Value
	payload.Store(expiredBody)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(payload.Load().(string))))
	}))
	defer srv.Close()

	origDirect := directSubscriptionClient
	directSubscriptionClient = func() *http.Client { return srv.Client() }
	t.Cleanup(func() { directSubscriptionClient = origDirect })

	old = configure.GetSubscription(0)
	old.Address = srv.URL
	if err := configure.SetSubscription(0, old); err != nil {
		t.Fatal(err)
	}

	// Update returning expired placeholder node must be blocked.
	_, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{BypassProxy: true})
	var coded *common.CodedError
	if !errors.As(err, &coded) || coded.Code != "SUBSCRIPTION_SUSPICIOUS_UPDATE" {
		t.Fatalf("expected SUBSCRIPTION_SUSPICIOUS_UPDATE, got %v", err)
	}
	if got := len(configure.GetSubscription(0).Servers); got != 6 {
		t.Fatalf("existing servers were overwritten: got %d, want 6", got)
	}
	rtErr, ok := configure.GetSubscriptionRuntimeError(old.DatabaseID)
	if !ok || rtErr.Message == "" {
		t.Fatal("expected runtime error recorded after blocked suspicious update")
	}

	// Cliff drop with innocuous name (6 -> 1) must also be blocked unless ForceOverwrite is true.
	payload.Store("http-proxy://127.0.0.1:10099#Notice")
	if _, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{BypassProxy: true}); !errors.As(err, &coded) || coded.Code != "SUBSCRIPTION_SUSPICIOUS_UPDATE" {
		t.Fatalf("expected cliff drop block, got %v", err)
	}

	// ForceOverwrite succeeds, creates a snapshot of the 6 prior nodes, and
	// retains the currently connected server #1 alongside the 1 incoming node.
	if _, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{BypassProxy: true, ForceOverwrite: true}); err != nil {
		t.Fatalf("ForceOverwrite failed: %v", err)
	}
	if got := len(configure.GetSubscription(0).Servers); got != 2 {
		t.Fatalf("servers after force overwrite (1 new + 1 retained connected) = %d, want 2", got)
	}
	if _, ok := configure.GetSubscriptionRuntimeError(old.DatabaseID); ok {
		t.Fatal("runtime error should clear after successful update")
	}

	snaps, err := ListSubscriptionSnapshots(0)
	if err != nil || len(snaps) != 1 || snaps[0].ServerCount != 6 {
		t.Fatalf("snapshots = %+v, err=%v", snaps, err)
	}

	// Rollback restores all 6 nodes.
	rbRes, err := RollbackSubscription(0, snaps[0].ID)
	if err != nil || rbRes.NodeCount != 6 {
		t.Fatalf("rollback failed: res=%+v err=%v", rbRes, err)
	}
	if got := len(configure.GetSubscription(0).Servers); got != 6 {
		t.Fatalf("servers after rollback = %d, want 6", got)
	}

	// Snapshot cap keeps at most DefaultMaxSubscriptionSnapshots rows.
	for i := 0; i < 5; i++ {
		lines := make([]string, 0, 5)
		for j := 1; j <= 5; j++ {
			lines = append(lines, fmt.Sprintf("http-proxy://127.0.0.1:%d#gen-%d-%d", 11000+i*10+j, i, j))
		}
		payload.Store(strings.Join(lines, "\n"))
		if _, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{BypassProxy: true}); err != nil {
			t.Fatalf("update %d failed: %v", i, err)
		}
	}
	snaps, err = ListSubscriptionSnapshots(0)
	if err != nil || len(snaps) != db.DefaultMaxSubscriptionSnapshots {
		t.Fatalf("snapshot retention got %d (err=%v), want %d", len(snaps), err, db.DefaultMaxSubscriptionSnapshots)
	}
}

func TestOfflineSubscriptionImportInPlaceUpdateAndAtomicReplace(t *testing.T) {
	resetSubscription(t)
	clashYAML := `proxies:
  - {name: SG-01, type: trojan, server: sg1.example.test, port: 443, password: pw1, sni: sg1.example.test}
  - {name: SG-02, type: trojan, server: sg2.example.test, port: 443, password: pw2, sni: sg2.example.test}
`
	res, err := ImportSubscriptionDetailed("", SubscriptionFetchOptions{
		Content:   clashYAML,
		Remarks:   "Flower_Trojan",
		Temporary: true,
	})
	if err != nil || res.Route != "offline" || res.NodeCount != 2 {
		t.Fatalf("offline import failed: res=%+v err=%v", res, err)
	}
	idx := configure.GetLenSubscriptions() - 1
	sub := configure.GetSubscription(idx)
	if !sub.IsLocal() || !sub.Temporary || sub.Remarks != "Flower_Trojan" {
		t.Fatalf("unexpected local subscription: %+v", sub)
	}
	touched := touch.GenerateTouch().Subscriptions[idx]
	if !touched.IsLocal || touched.Host != "" || touched.Temporary == nil || !*touched.Temporary {
		t.Fatalf("unexpected touch subscription: %+v", touched)
	}

	// Plain remote refresh on a local subscription must return SUBSCRIPTION_LOCAL_ONLY.
	_, err = UpdateSubscriptionDetailed(idx, false, SubscriptionFetchOptions{})
	var coded *common.CodedError
	if !errors.As(err, &coded) || coded.Code != "SUBSCRIPTION_LOCAL_ONLY" {
		t.Fatalf("expected SUBSCRIPTION_LOCAL_ONLY, got %v", err)
	}

	// In-place offline content update replaces nodes and creates a snapshot.
	updatedYAML := `proxies:
  - {name: SG-01, type: trojan, server: sg1.example.test, port: 443, password: pw1, sni: sg1.example.test}
  - {name: US-01, type: trojan, server: us1.example.test, port: 443, password: pw3, sni: us1.example.test}
  - {name: US-02, type: trojan, server: us2.example.test, port: 443, password: pw4, sni: us2.example.test}
`
	res2, err := UpdateSubscriptionDetailed(idx, false, SubscriptionFetchOptions{Content: updatedYAML})
	if err != nil || res2.Route != "offline" || res2.NodeCount != 3 {
		t.Fatalf("in-place offline update failed: res=%+v err=%v", res2, err)
	}
	snaps, err := ListSubscriptionSnapshots(idx)
	if err != nil || len(snaps) != 1 || snaps[0].ServerCount != 2 {
		t.Fatalf("expected snapshot of previous 2 offline nodes, got %+v err=%v", snaps, err)
	}

	// Atomic replace URL: failed fetch must leave old address intact.
	origAddr := configure.GetSubscription(idx).Address
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer badSrv.Close()
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, updatedYAML)
	}))
	defer goodSrv.Close()

	origDirect := directSubscriptionClient
	directSubscriptionClient = func() *http.Client { return goodSrv.Client() }
	t.Cleanup(func() { directSubscriptionClient = origDirect })

	if _, err := UpdateSubscriptionDetailed(idx, false, SubscriptionFetchOptions{BypassProxy: true, Address: badSrv.URL}); err == nil {
		t.Fatal("expected failing replacement URL to return error")
	}
	if got := configure.GetSubscription(idx).Address; got != origAddr {
		t.Fatalf("failed replace mutated address: got %q, want %q", got, origAddr)
	}

	// Successful replace URL updates both address and servers atomically.
	if _, err := UpdateSubscriptionDetailed(idx, false, SubscriptionFetchOptions{BypassProxy: true, Address: goodSrv.URL}); err != nil {
		t.Fatalf("replace URL update failed: %v", err)
	}
	if got := configure.GetSubscription(idx).Address; got != goodSrv.URL {
		t.Fatalf("address after replace = %q, want %q", got, goodSrv.URL)
	}
}

func TestAutomationSkipsTemporaryAndBacksOffOnExpiry(t *testing.T) {
	sub := resetSubscription(t)
	sub.UpdateMode = configure.SubscriptionUpdateAtInterval
	sub.UpdateIntervalMinutes = 5
	sub.Temporary = true
	if err := configure.SetSubscription(0, sub); err != nil {
		t.Fatal(err)
	}

	var fetchCalls atomic.Int32
	worker := newAutomation()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	worker.now = func() time.Time { return now }
	worker.fetch = func(context.Context, string, bool) ([]serverObj.ServerObj, subscriptionMetadata, error) {
		fetchCalls.Add(1)
		return nil, subscriptionMetadata{}, &httpStatusError{StatusCode: http.StatusForbidden, Status: "403 Forbidden"}
	}
	worker.step(context.Background())
	if fetchCalls.Load() != 0 {
		t.Fatalf("temporary subscription should be skipped by automation, got %d fetch calls", fetchCalls.Load())
	}

	// Non-temporary subscription hitting 403 must back off at least 15 minutes (exceeding its 5-minute interval).
	sub.Temporary = false
	if err := configure.SetSubscription(0, sub); err != nil {
		t.Fatal(err)
	}
	next := worker.step(context.Background())
	if fetchCalls.Load() != 1 {
		t.Fatalf("expected 1 fetch call, got %d", fetchCalls.Load())
	}
	if next.Sub(now) < 15*time.Minute {
		t.Fatalf("expected >=15m expiry backoff after 403, got %v", next.Sub(now))
	}
}

func TestSubscriptionUpdateClearsSavedUAAndPersists403Fallback(t *testing.T) {
	old := resetSubscription(t)
	setting := configure.GetSettingNotNil()
	setting.ProxyModeWhenSubscribe = configure.ProxyModeDirect
	setting.SubscriptionUserAgent = ""
	setting.SubscriptionAutoRetryUA = true
	if err := configure.SetSetting(setting); err != nil {
		t.Fatal(err)
	}

	var seenUAs []string
	var rejectDefault atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUAs = append(seenUAs, r.UserAgent())
		if rejectDefault.Load() && strings.Contains(strings.ToLower(r.UserAgent()), "v2raya") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte("http-proxy://127.0.0.1:10001#node-1\nhttp-proxy://127.0.0.1:10002#node-2")))
	}))
	defer srv.Close()

	origDirect := directSubscriptionClient
	directSubscriptionClient = func() *http.Client { return srv.Client() }
	t.Cleanup(func() { directSubscriptionClient = origDirect })

	old.Address = srv.URL
	old.UserAgent = configure.SubscriptionUAClashMeta
	if err := configure.SetSubscription(0, old); err != nil {
		t.Fatal(err)
	}

	// Explicit empty UserAgentSet clears saved clash_meta back to global default UA.
	if _, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{
		UserAgent:    "",
		UserAgentSet: true,
	}); err != nil {
		t.Fatalf("update clearing UA failed: %v", err)
	}
	if got := configure.GetSubscription(0).UserAgent; got != "" {
		t.Fatalf("saved UserAgent = %q, want empty", got)
	}
	if len(seenUAs) != 1 || !strings.Contains(seenUAs[0], "v2rayA/") {
		t.Fatalf("expected global default UA after clearing, got %v", seenUAs)
	}

	// Existing subscription with empty UA hitting 403 must persist working clash_meta preset.
	seenUAs = nil
	rejectDefault.Store(true)
	res, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{})
	if err != nil {
		t.Fatalf("403 fallback on update failed: %v", err)
	}
	if !res.UAFallbackUsed || configure.GetSubscription(0).UserAgent != configure.SubscriptionUAClashMeta {
		t.Fatalf("expected persisted clash_meta after 403 fallback, res=%+v savedUA=%q", res, configure.GetSubscription(0).UserAgent)
	}
}

func TestSubscriptionReplaceRecordsOriginalSnapshotAddress(t *testing.T) {
	old := resetSubscription(t)
	origAddr := old.Address

	plan, err := PrepareSubscriptionUpdate(0, SubscriptionFetchOptions{
		Address:   "http://replaced.invalid/feed",
		UserAgent: configure.SubscriptionUAClashMeta,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Release()

	if _, err := CommitSubscriptionUpdate(plan, []serverObj.ServerObj{namedTestServer(t, 10002, "server-10001")}, subscriptionMetadata{}, SubscriptionFetchResult{}, false); err != nil {
		t.Fatalf("CommitSubscriptionUpdate failed: %v", err)
	}
	after := configure.GetSubscription(0)
	if after.Address != "http://replaced.invalid/feed" || after.UserAgent != configure.SubscriptionUAClashMeta {
		t.Fatalf("replacement metadata not persisted: addr=%q ua=%q", after.Address, after.UserAgent)
	}
	snaps, err := ListSubscriptionSnapshots(0)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot, got snaps=%+v err=%v", snaps, err)
	}
	if snaps[0].Address != origAddr {
		t.Fatalf("snapshot recorded address %q, want original %q", snaps[0].Address, origAddr)
	}
}

func TestCommitSubscriptionUpdateRejectsStaleSourceAfterConcurrentAddressChange(t *testing.T) {
	old := resetSubscription(t)
	plan, err := PrepareSubscriptionUpdate(0, SubscriptionFetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Release()

	item := touch.GenerateTouch().Subscriptions[0]
	item.Address = "http://updated.invalid/new-feed"
	if err := ModifySubscriptionRemark(item); err != nil {
		t.Fatalf("ModifySubscriptionRemark failed: %v", err)
	}

	if shouldRecordPreparedFetchError(plan) {
		t.Fatal("shouldRecordPreparedFetchError returned true after subscription address changed")
	}

	_, err = CommitSubscriptionUpdate(plan, []serverObj.ServerObj{namedTestServer(t, 10002, "server-10001")}, subscriptionMetadata{}, SubscriptionFetchResult{}, false)
	if err == nil {
		t.Fatal("CommitSubscriptionUpdate accepted stale fetch after URL change")
	}
	var coded *common.CodedError
	if !errors.As(err, &coded) || coded.Code != "SUBSCRIPTION_CHANGED" {
		t.Fatalf("expected SUBSCRIPTION_CHANGED, got %v", err)
	}
	after := configure.GetSubscription(0)
	if after.Address != "http://updated.invalid/new-feed" || after.Servers[0].ServerObj.GetPort() != old.Servers[0].ServerObj.GetPort() {
		t.Fatalf("stale commit mutated subscription: addr=%q port=%d", after.Address, after.Servers[0].ServerObj.GetPort())
	}
}

func TestInvalidFetchModeRejectedBeforeIOAndDualRouteKeepsExpiryBackoff(t *testing.T) {
	origDirect, origProxy, origAvail := directSubscriptionClient, proxySubscriptionClient, proxyRouteAvailable
	t.Cleanup(func() {
		directSubscriptionClient = origDirect
		proxySubscriptionClient = origProxy
		proxyRouteAvailable = origAvail
	})

	sub := resetSubscription(t)
	var hits, dirCalls, proxyCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusGone)
	}))
	defer srv.Close()

	directSubscriptionClient = func() *http.Client { dirCalls.Add(1); return srv.Client() }
	proxySubscriptionClient = func() (*http.Client, error) { proxyCalls.Add(1); return srv.Client(), nil }
	proxyRouteAvailable = func() bool { return true }

	sub.Address = srv.URL
	sub.UpdateMode = configure.SubscriptionUpdateAtInterval
	sub.UpdateIntervalMinutes = 5
	if err := configure.SetSubscription(0, sub); err != nil {
		t.Fatal(err)
	}
	cfg := configure.GetSettingNotNil()
	cfg.ProxyModeWhenSubscribe = configure.ProxyModeProxy
	if err := configure.SetSetting(cfg); err != nil {
		t.Fatal(err)
	}

	// Unknown fetchMode must be rejected with BAD_REQUEST before any HTTP I/O.
	_, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{FetchMode: "proyx"})
	if err == nil {
		t.Fatal("expected error for invalid fetchMode")
	}
	var coded *common.CodedError
	if !errors.As(err, &coded) || coded.Code != "BAD_REQUEST" {
		t.Fatalf("expected BAD_REQUEST for invalid fetchMode, got %v", err)
	}
	if hits.Load() != 0 || dirCalls.Load() != 0 || proxyCalls.Load() != 0 {
		t.Fatalf("invalid fetchMode performed I/O: hits=%d direct=%d proxy=%d", hits.Load(), dirCalls.Load(), proxyCalls.Load())
	}

	// Dual-route modes hitting 410 on both routes must preserve *httpStatusError for expiry backoff.
	for _, mode := range []configure.ProxyMode{configure.ProxyModeDirect, configure.ProxyModeAutoProxy, configure.ProxyModeAutoDirect} {
		hits.Store(0)
		cfg.ProxyModeWhenSubscribe = mode
		if err := configure.SetSetting(cfg); err != nil {
			t.Fatal(err)
		}
		w := newAutomation()
		now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		w.now = func() time.Time { return now }
		next := w.step(context.Background())
		if next.Sub(now) < 15*time.Minute {
			t.Fatalf("mode=%s lost 410 expiry backoff: next=%v (hits=%d)", mode, next.Sub(now), hits.Load())
		}
	}
}

