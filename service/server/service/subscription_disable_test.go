package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/touch"
)

func boolPtr(v bool) *bool { return &v }

func setupFreshSubscriptionDB(t *testing.T) {
	t.Helper()
	env := conf.GetEnvironmentConfig()
	old := env.Config
	env.Config = t.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	if err := configure.InitDefaultOutbound(); err != nil {
		t.Fatalf("InitDefaultOutbound: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		env.Config = old
	})
}

func TestSubscriptionDisableSemanticsAndReEnable(t *testing.T) {
	setupFreshSubscriptionDB(t)
	if err := configure.AddOutbound("media"); err != nil {
		t.Fatal(err)
	}
	if err := configure.SetActiveOutbound("media"); err != nil {
		t.Fatal(err)
	}

	sLocal := configure.ServerRaw{ServerObj: &serverObj.SOCKS{Server: "192.0.2.1", Port: 1080, Protocol: "socks5", Name: "Local-1"}}
	sSub0A := configure.ServerRaw{ServerObj: &serverObj.SOCKS{Server: "192.0.2.10", Port: 1080, Protocol: "socks5", Name: "Sub0-A"}}
	sSub0B := configure.ServerRaw{ServerObj: &serverObj.SOCKS{Server: "192.0.2.11", Port: 1080, Protocol: "socks5", Name: "Sub0-B"}}
	sSub1A := configure.ServerRaw{ServerObj: &serverObj.SOCKS{Server: "192.0.2.20", Port: 1080, Protocol: "socks5", Name: "Sub1-A"}}

	if err := configure.AppendServers([]*configure.ServerRaw{&sLocal}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{
		{
			Address:               "https://sub0.example.test/feed",
			Remarks:               "Sub0",
			UpdateMode:            configure.SubscriptionUpdateAtInterval,
			UpdateIntervalMinutes: 30,
			AutoSelect:            true,
			Servers:               []configure.ServerRaw{sSub0A, sSub0B},
		},
		{
			Address:    "https://sub1.example.test/feed",
			Remarks:    "Sub1",
			UpdateMode: configure.SubscriptionUpdateOnStart,
			Servers:    []configure.ServerRaw{sSub1A},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Put Sub0 nodes into both "proxy" and "media", plus Local-1 & Sub1-A in "proxy".
	for _, ref := range []configure.NodeRef{
		{TYPE: configure.ServerType, ID: 1, Outbound: "proxy"},
		{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 0, Outbound: "proxy"},
		{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 0, Outbound: "media"},
		{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 1, Outbound: "proxy"},
	} {
		if err := configure.AddConnect(ref); err != nil {
			t.Fatal(err)
		}
	}
	mediaSetting := configure.GetOutboundSetting("media")
	mediaSetting.Selected = sSub0A.ServerObj.ExportToURL()
	if err := configure.SetOutboundSetting("media", mediaSetting); err != nil {
		t.Fatal(err)
	}
	if eff := configure.ResolveEffectiveOutbound(); eff != "media" {
		t.Fatalf("expected effective outbound media before disable, got %q", eff)
	}

	// Disable Sub0 via ModifySubscriptionRemark.
	mode := configure.SubscriptionUpdateAtInterval
	regular := 30
	err := ModifySubscriptionRemark(touch.Subscription{
		ID:                    1,
		TYPE:                  configure.SubscriptionType,
		Address:               "https://sub0.example.test/feed",
		Remarks:               "Sub0",
		UpdateMode:            &mode,
		UpdateIntervalMinutes: &regular,
		AutoSelect:            true,
		Disabled:              boolPtr(true),
	})
	if err != nil {
		t.Fatalf("disable failed: %v", err)
	}

	sub0 := configure.GetSubscription(0)
	if !sub0.Disabled {
		t.Fatal("expected sub0.Disabled to persist as true")
	}
	if sub0.UpdateMode != configure.SubscriptionUpdateAtInterval || sub0.UpdateIntervalMinutes != 30 || !sub0.AutoSelect {
		t.Fatalf("expected update policy preserved while disabled, got %+v", sub0)
	}

	// Sub0 nodes must be removed from both "proxy" and "media", while Local-1 and Sub1-A remain.
	if got := configure.GetConnectedServersByOutbound("media"); got != nil && got.Len() != 0 {
		t.Fatalf("expected media outbound cleared after disabling sub0, got %+v", got.Get())
	}
	if st := configure.GetOutboundSetting("media"); st.Selected != "" {
		t.Fatalf("expected pinned Selected cleared for media, got %q", st.Selected)
	}
	proxyMembers := configure.GetConnectedServersByOutbound("proxy").Get()
	if len(proxyMembers) != 2 {
		t.Fatalf("expected 2 remaining members in proxy (Local-1 + Sub1-A), got %+v", proxyMembers)
	}
	for _, m := range proxyMembers {
		if m.TYPE == configure.SubscriptionServerType && m.Sub == 0 {
			t.Fatalf("disabled sub0 node remained in proxy: %+v", m)
		}
	}
	// Effective outbound must fall back from empty "media" to "proxy".
	if eff := configure.ResolveEffectiveOutbound(); eff != "proxy" {
		t.Fatalf("expected effective outbound fallback to proxy, got %q", eff)
	}

	// Touch must expose disabled=true and exclude disabled connected refs.
	generated := touch.GenerateTouch()
	if generated.Subscriptions[0].Disabled == nil || !*generated.Subscriptions[0].Disabled {
		t.Fatalf("expected touch subscription[0].Disabled=true, got %+v", generated.Subscriptions[0].Disabled)
	}

	// Updates, rollbacks, Connect, ReplaceOutboundConnections, and SelectServersFromSubscription must reject disabled sub0.
	checkDisabledCode := func(name string, err error) {
		t.Helper()
		var coded *common.CodedError
		if !errors.As(err, &coded) || coded.Code != "SUBSCRIPTION_DISABLED" {
			t.Fatalf("%s: expected SUBSCRIPTION_DISABLED, got %v", name, err)
		}
	}
	_, err = UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{Content: "socks5://127.0.0.1:1080#x"})
	checkDisabledCode("UpdateSubscriptionDetailed", err)
	_, err = RollbackSubscription(0, 0)
	checkDisabledCode("RollbackSubscription", err)
	err = Connect(&configure.NodeRef{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 0, Outbound: "proxy"})
	checkDisabledCode("Connect", err)
	err = ReplaceOutboundConnections("proxy", []configure.NodeRef{{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 0, Outbound: "proxy"}})
	checkDisabledCode("ReplaceOutboundConnections", err)
	err = SelectServersFromSubscription(0, false)
	checkDisabledCode("SelectServersFromSubscription", err)

	// Re-enable Sub0: policy preserved, AutoSelect adds Sub0 nodes back to "proxy" without starting a stopped core.
	err = ModifySubscriptionRemark(touch.Subscription{
		ID:                    1,
		TYPE:                  configure.SubscriptionType,
		Address:               "https://sub0.example.test/feed",
		Remarks:               "Sub0",
		UpdateMode:            &mode,
		UpdateIntervalMinutes: &regular,
		AutoSelect:            true,
		Disabled:              boolPtr(false),
	})
	if err != nil {
		t.Fatalf("re-enable failed: %v", err)
	}
	if configure.GetSubscription(0).Disabled {
		t.Fatal("expected sub0.Disabled=false after re-enabling")
	}
	if got := configure.GetConnectedServersByOutbound("proxy").Len(); got != 4 {
		t.Fatalf("expected autoSelect to restore sub0's 2 nodes to proxy (total 4), got %d", got)
	}
}

func TestAutomationSkipsDisabledAndIsolatesSingleSubscriptionErrors(t *testing.T) {
	setupFreshSubscriptionDB(t)
	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{
		{
			Address:               "https://disabled.example.test/feed",
			UpdateMode:            configure.SubscriptionUpdateAtInterval,
			UpdateIntervalMinutes: 10,
			Disabled:              true,
			Servers:               []configure.ServerRaw{{ServerObj: &serverObj.SOCKS{Server: "192.0.2.1", Port: 1080, Protocol: "socks5", Name: "D1"}}},
		},
		{
			Address:               "https://broken.example.test/feed",
			UpdateMode:            configure.SubscriptionUpdateAtInterval,
			UpdateIntervalMinutes: 10,
			Servers:               []configure.ServerRaw{{ServerObj: &serverObj.SOCKS{Server: "192.0.2.2", Port: 1080, Protocol: "socks5", Name: "B1"}}},
		},
		{
			Address:               "https://healthy.example.test/feed",
			UpdateMode:            configure.SubscriptionUpdateAtInterval,
			UpdateIntervalMinutes: 10,
			Servers:               []configure.ServerRaw{{ServerObj: &serverObj.SOCKS{Server: "192.0.2.3", Port: 1080, Protocol: "socks5", Name: "H-Old"}}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var fetched []string
	worker := newAutomation()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	worker.now = func() time.Time { return now }
	worker.fetch = func(_ context.Context, addr string, _ bool) ([]serverObj.ServerObj, subscriptionMetadata, error) {
		fetched = append(fetched, addr)
		switch addr {
		case "https://broken.example.test/feed":
			return nil, subscriptionMetadata{}, errors.New("upstream 502 bad gateway")
		case "https://healthy.example.test/feed":
			return []serverObj.ServerObj{
				&serverObj.SOCKS{Server: "192.0.2.33", Port: 1080, Protocol: "socks5", Name: "H-New"},
			}, subscriptionMetadata{}, nil
		default:
			t.Errorf("unexpected fetch for %s", addr)
			return nil, subscriptionMetadata{}, errors.New("should not fetch disabled subscription")
		}
	}

	worker.step(context.Background())

	if len(fetched) != 2 || fetched[0] != "https://broken.example.test/feed" || fetched[1] != "https://healthy.example.test/feed" {
		t.Fatalf("unexpected fetch sequence: %v", fetched)
	}
	// Disabled subscription untouched.
	if got := configure.GetSubscription(0).Servers[0].ServerObj.GetName(); got != "D1" {
		t.Fatalf("disabled subscription changed: %q", got)
	}
	// Broken subscription kept its existing nodes and recorded runtime error.
	broken := configure.GetSubscription(1)
	if len(broken.Servers) != 1 || broken.Servers[0].ServerObj.GetName() != "B1" {
		t.Fatalf("broken subscription did not retain existing servers: %+v", broken.Servers)
	}
	if rtErr, ok := configure.GetSubscriptionRuntimeError(broken.DatabaseID); !ok || !strings.Contains(rtErr.Message, "502") {
		t.Fatalf("expected runtime error recorded for broken subscription, got %+v ok=%v", rtErr, ok)
	}
	// Healthy subscription updated normally despite the preceding subscription failing.
	healthy := configure.GetSubscription(2)
	if len(healthy.Servers) != 1 || healthy.Servers[0].ServerObj.GetName() != "H-New" {
		t.Fatalf("healthy subscription failed to update: %+v", healthy.Servers)
	}
}

func TestPerNodeFaultIsolationDuringParseAndStoreUpdate(t *testing.T) {
	setupFreshSubscriptionDB(t)

	// 1. SIP008 with 1 invalid entry (bad port) + 1 malformed cipher + 2 valid entries.
	sip008 := `{
		"version": 1,
		"servers": [
			{"server": "good1.example.test", "server_port": 8388, "password": "pw1", "method": "aes-256-gcm", "remarks": "Good-1"},
			{"server": "", "server_port": 0, "password": "bad", "method": "aes-256-gcm", "remarks": "Bad-EmptyHost"},
			{"server": "badcipher.example.test", "server_port": 8388, "password": "pw", "method": "rc4-md5", "remarks": "Bad-StreamCipher"},
			{"server": "good2.example.test", "server_port": 8389, "password": "pw2", "method": "chacha20-ietf-poly1305", "remarks": "Good-2"}
		]
	}`
	nodes, _, skipped, err := ResolveByLinesWithSkipped(sip008)
	if err != nil {
		t.Fatalf("SIP008 with partial bad entries failed: %v", err)
	}
	if len(nodes) != 2 || skipped != 2 {
		t.Fatalf("expected 2 valid and 2 skipped SIP008 nodes, got len=%d skipped=%d", len(nodes), skipped)
	}

	// 2. Line-based subscription with malformed lines skipped cleanly and counted.
	lines := strings.Join([]string{
		"socks5://192.0.2.1:1080#Line-Good-1",
		"not-a-valid-link-at-all",
		"ssr://invalid-ssr-link",
		"http-proxy://192.0.2.2:8080#Line-Good-2",
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(lines)))
	}))
	defer srv.Close()

	origDirect := directSubscriptionClient
	directSubscriptionClient = func() *http.Client { return srv.Client() }
	t.Cleanup(func() { directSubscriptionClient = origDirect })

	setting := configure.GetSettingNotNil()
	setting.ProxyModeWhenSubscribe = configure.ProxyModeDirect
	_ = configure.SetSetting(setting)

	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{
		{
			Address: srv.URL,
			Servers: []configure.ServerRaw{
				{ServerObj: &serverObj.SOCKS{Server: "192.0.2.1", Port: 1080, Protocol: "socks5", Name: "Line-Good-1"}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Inject a stale out-of-range connected ref for this subscription (ID=99)
	// alongside a valid ref (ID=1); update must prune ID=99 instead of failing.
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 0, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.SubscriptionServerType, ID: 99, Sub: 0, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}

	res, err := UpdateSubscriptionDetailed(0, false, SubscriptionFetchOptions{})
	if err != nil {
		t.Fatalf("UpdateSubscriptionDetailed failed on partial bad nodes / stale ref: %v", err)
	}
	if res.NodeCount != 2 || res.SkippedNodes != 2 {
		t.Fatalf("expected NodeCount=2 SkippedNodes=2, got %+v", res)
	}
	connected := configure.GetConnectedServersByOutbound("proxy").Get()
	if len(connected) != 1 || connected[0].ID != 1 {
		t.Fatalf("expected stale ref pruned and valid ref preserved, got %+v", connected)
	}

	// 3. Bytes2SubscriptionRaw isolates a corrupt stored server entry without discarding the subscription.
	rawJSON := []byte(`{"databaseId":1,"address":"https://x.test","servers":[{"serverObj":{"protocol":"unknown_corrupt_proto"}},{"serverObj":{"protocol":"socks5","server":"192.0.2.9","port":1080,"name":"Surviving"}}]}`)
	decoded, err := configure.Bytes2SubscriptionRaw(rawJSON)
	if err != nil {
		t.Fatalf("Bytes2SubscriptionRaw failed on single corrupt server: %v", err)
	}
	if len(decoded.Servers) != 1 || decoded.Servers[0].ServerObj.GetName() != "Surviving" {
		t.Fatalf("expected surviving valid server decoded, got %+v", decoded.Servers)
	}
}
