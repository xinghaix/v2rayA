package configure

import (
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func setupPhase2ConfigureDB(t *testing.T) {
	t.Helper()
	_ = db.Close()
	cfg := conf.GetEnvironmentConfig()
	prev := cfg.Config
	cfg.Config = t.TempDir()
	t.Cleanup(func() {
		_ = db.Close()
		cfg.Config = prev
	})
	db.GetDB()
}

func TestSettingAndAccountsCacheInvalidation(t *testing.T) {
	setupPhase2ConfigureDB(t)

	// Fresh DB has no accounts; cache returns false, then invalidates on SetAccount.
	if HasAnyAccounts() {
		t.Fatal("expected no accounts in fresh DB")
	}
	// Second read hits cache.
	if HasAnyAccounts() {
		t.Fatal("expected cached HasAnyAccounts=false")
	}
	if err := SetAccount("admin", "$2a$10$abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"); err != nil {
		t.Fatalf("SetAccount: %v", err)
	}
	if !HasAnyAccounts() {
		t.Fatal("expected HasAnyAccounts=true immediately after SetAccount")
	}
	if err := ResetAccounts(); err != nil {
		t.Fatalf("ResetAccounts: %v", err)
	}
	if HasAnyAccounts() {
		t.Fatal("expected HasAnyAccounts=false immediately after ResetAccounts")
	}

	// Setting cache must return independent copies and invalidate on both SetSetting and direct db.Set.
	s1 := GetSettingNotNil()
	s1.LogLevel = "mutated-local-copy"
	if got := GetSettingNotNil().LogLevel; got == "mutated-local-copy" {
		t.Fatal("caller mutation leaked into GetSettingNotNil cache")
	}
	s2 := GetSettingNotNil()
	s2.LogLevel = "warning"
	if err := SetSetting(s2); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if got := GetSettingNotNil().LogLevel; got != "warning" {
		t.Fatalf("expected LogLevel=warning after SetSetting, got %q", got)
	}
	if err := db.Set("system", "setting", map[string]interface{}{"logLevel": "error"}); err != nil {
		t.Fatalf("direct db.Set: %v", err)
	}
	if got := GetSettingNotNil().LogLevel; got != "error" {
		t.Fatalf("expected direct db.Set to invalidate GetSettingNotNil cache, got %q", got)
	}
}

func TestSubscriptionMetaUpdatePreservesServersAndSortReindex(t *testing.T) {
	setupPhase2ConfigureDB(t)

	obj1, err := serverObj.NewFromLink("vless", "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#node-1")
	if err != nil {
		t.Fatal(err)
	}
	obj2, err := serverObj.NewFromLink("vless", "vless://22222222-2222-2222-2222-222222222222@2.2.2.2:443#node-2")
	if err != nil {
		t.Fatal(err)
	}
	sub := &SubscriptionRaw{
		Address: "https://example.com/sub",
		Remarks: "initial",
		Servers: []ServerRaw{{ServerObj: obj1, Latency: "20ms"}, {ServerObj: obj2, Latency: "30ms"}},
	}
	if err := AppendSubscriptions([]*SubscriptionRaw{sub}); err != nil {
		t.Fatal(err)
	}
	metas := GetSubscriptionMetas()
	if len(metas) != 1 || metas[0].Remarks != "initial" || len(metas[0].Servers) != 0 {
		t.Fatalf("unexpected GetSubscriptionMetas: %+v", metas)
	}
	if idx := GetSubscriptionIndexByDatabaseID(metas[0].DatabaseID); idx != 0 {
		t.Fatalf("GetSubscriptionIndexByDatabaseID=%d, want 0", idx)
	}

	metas[0].Remarks = "renamed"
	if err := SetSubscriptionMeta(0, &metas[0]); err != nil {
		t.Fatalf("SetSubscriptionMeta: %v", err)
	}
	full := GetSubscription(0)
	if full == nil || full.Remarks != "renamed" || len(full.Servers) != 2 || full.Servers[0].Latency != "20ms" || full.Servers[1].Latency != "30ms" {
		t.Fatalf("SetSubscriptionMeta did not preserve servers cleanly: %+v", full)
	}

	// Verify O(N log N) ROW_NUMBER() compaction on standalone server deletion.
	batch := []*ServerRaw{{ServerObj: obj1, Latency: "1ms"}, {ServerObj: obj2, Latency: "2ms"}, {ServerObj: obj1, Latency: "3ms"}}
	if err := AppendServers(batch); err != nil {
		t.Fatal(err)
	}
	if err := RemoveServers([]int{1}); err != nil {
		t.Fatalf("RemoveServers: %v", err)
	}
	remaining := GetServers()
	if len(remaining) != 2 || remaining[0].Latency != "1ms" || remaining[1].Latency != "3ms" {
		t.Fatalf("unexpected remaining servers after delete+reindex: %+v", remaining)
	}
}
