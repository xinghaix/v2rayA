package configure

import (
	"testing"

	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func TestGetSettingNotNilSubscriptionDefaultsAndPreservation(t *testing.T) {
	setupAutoStartTestDB(t)

	// Legacy setting without subscriptionUserAgent / subscriptionAutoRetryUA gets safe defaults.
	if err := db.Set("system", "setting", map[string]interface{}{"logLevel": "info", "transparent": "close"}); err != nil {
		t.Fatal(err)
	}
	s := GetSettingNotNil()
	if !s.SubscriptionAutoRetryUA {
		t.Error("SubscriptionAutoRetryUA = false, want true by default")
	}
	if s.SubscriptionUserAgent != "" {
		t.Errorf("SubscriptionUserAgent = %q, want empty", s.SubscriptionUserAgent)
	}

	// Explicit false and custom UA survive round-trip.
	s.ProxyModeWhenSubscribe = ProxyModeAutoProxy
	s.SubscriptionUserAgent = SubscriptionUAClashMeta
	s.SubscriptionAutoRetryUA = false
	if err := SetSetting(s); err != nil {
		t.Fatal(err)
	}
	got := GetSettingNotNil()
	if got.ProxyModeWhenSubscribe != ProxyModeAutoProxy ||
		got.SubscriptionUserAgent != SubscriptionUAClashMeta ||
		got.SubscriptionAutoRetryUA != false {
		t.Fatalf("round-trip failed: %+v", got)
	}

	// Explicit empty UA survives round-trip.
	got.SubscriptionUserAgent = ""
	if err := SetSetting(got); err != nil {
		t.Fatal(err)
	}
	if ua := GetSettingNotNil().SubscriptionUserAgent; ua != "" {
		t.Fatalf("empty SubscriptionUserAgent not preserved: %q", ua)
	}
}

func TestSubscriptionMetadataPersistenceAndSnapshotCleanup(t *testing.T) {
	setupAutoStartTestDB(t)

	srv, err := serverObj.NewFromLink("trojan", "trojan://pw@example.test:443#n1")
	if err != nil {
		t.Fatal(err)
	}
	if err := AppendSubscriptions([]*SubscriptionRaw{{
		Address:   "https://example.test/sub",
		Remarks:   "TempSub",
		UserAgent: SubscriptionUAClashVerge,
		Temporary: true,
		Servers:   []ServerRaw{{ServerObj: srv, Latency: "10ms"}},
	}}); err != nil {
		t.Fatal(err)
	}
	sub := GetSubscription(0)
	if sub == nil || sub.UserAgent != SubscriptionUAClashVerge || !sub.Temporary || sub.DatabaseID <= 0 {
		t.Fatalf("unexpected subscription after append: %+v", sub)
	}
	if err := SaveSubscriptionSnapshot(sub, 3); err != nil {
		t.Fatal(err)
	}
	SetSubscriptionRuntimeError(sub.DatabaseID, "403 Forbidden")
	if counts := CountSubscriptionSnapshotsBySubID(); counts[sub.DatabaseID] != 1 {
		t.Fatalf("snapshot count = %d, want 1", counts[sub.DatabaseID])
	}

	// Reopening the SQLite DB must preserve runtime error status across restarts.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Open(); err != nil {
		t.Fatal(err)
	}
	rtErr, ok := GetSubscriptionRuntimeError(sub.DatabaseID)
	if !ok || rtErr.Message != "403 Forbidden" || rtErr.At == "" {
		t.Fatalf("runtime error did not persist across restart: ok=%v err=%+v", ok, rtErr)
	}

	if err := RemoveSubscriptions([]int{0}); err != nil {
		t.Fatal(err)
	}
	if counts := CountSubscriptionSnapshotsBySubID(); counts[sub.DatabaseID] != 0 {
		t.Fatalf("snapshots leaked after subscription deletion: %+v", counts)
	}
	if _, ok := GetSubscriptionRuntimeError(sub.DatabaseID); ok {
		t.Fatal("runtime error leaked after subscription deletion")
	}
}

func TestServerRawRejectsNilServerObjAndRedactsCorruptLogs(t *testing.T) {
	if _, err := String2ServerRaw(`{"serverObj":null}`); err == nil {
		t.Fatal("String2ServerRaw accepted nil serverObj, want error")
	}
	if _, err := Bytes2ServerRaw([]byte(`{"serverObj":null}`)); err == nil {
		t.Fatal("Bytes2ServerRaw accepted nil serverObj, want error")
	}

	label := subscriptionLogLabel(7, "https://user:secret@sub.example.test/api/v1/feed?token=TOP_SECRET_TOKEN#frag")
	if label != "id=7 host=sub.example.test" {
		t.Fatalf("subscriptionLogLabel = %q, want %q", label, "id=7 host=sub.example.test")
	}
	if localLabel := subscriptionLogLabel(9, "local://my-secret-name-123"); localLabel != "id=9" {
		t.Fatalf("local subscriptionLogLabel = %q, want %q", localLabel, "id=9")
	}

	// Decoding a subscription with a corrupt server row and a nil serverObj skips both cleanly.
	rawSub := []byte(`{"databaseId":11,"address":"https://sub.example.test/feed?token=SECRET_MARKER","servers":[{"serverObj":{"protocol":"not-supported"}},{"serverObj":null}]}`)
	parsed, err := Bytes2SubscriptionRaw(rawSub)
	if err != nil {
		t.Fatalf("Bytes2SubscriptionRaw failed: %v", err)
	}
	if len(parsed.Servers) != 0 {
		t.Fatalf("expected 0 valid servers, got %d", len(parsed.Servers))
	}
}

func TestValidateProxyMode(t *testing.T) {
	for _, valid := range []ProxyMode{ProxyModeDirect, ProxyModeProxy, ProxyModePac, ProxyModeAutoProxy, ProxyModeAutoDirect} {
		if err := ValidateProxyMode(valid, false); err != nil {
			t.Errorf("ValidateProxyMode(%q, false) unexpected error: %v", valid, err)
		}
	}
	if err := ValidateProxyMode("", true); err != nil {
		t.Errorf("ValidateProxyMode(\"\", true) unexpected error: %v", err)
	}
	if err := ValidateProxyMode("", false); err == nil {
		t.Error("ValidateProxyMode(\"\", false) expected error, got nil")
	}
	for _, bad := range []ProxyMode{"proyx", "invalid", "socks"} {
		if err := ValidateProxyMode(bad, true); err == nil {
			t.Errorf("ValidateProxyMode(%q, true) expected error, got nil", bad)
		}
	}
}

