package configure

import (
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

func TestParseLanClientValue(t *testing.T) {
	validCases := []struct {
		raw      string
		wantVal  string
		wantType LanClientMatchType
	}{
		{"a4:83:e7:2b:91:04", "A4:83:E7:2B:91:04", LanClientTypeMAC},
		{"aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF", LanClientTypeMAC},
		{"  192.168.2.10  ", "192.168.2.10", LanClientTypeIPv4},
		{"192.168.2.10/24", "192.168.2.0/24", LanClientTypeCIDR},
		{"2408:824E:0148:1E00::1", "2408:824e:148:1e00::1", LanClientTypeIPv6},
		{"2408:824e:148:1e00::1234/64", "2408:824e:148:1e00::/64", LanClientTypeIPv6},
		{"::ffff:192.168.2.50", "192.168.2.50", LanClientTypeIPv4},
	}
	for _, tc := range validCases {
		gotVal, gotType, err := ParseLanClientValue(tc.raw)
		if err != nil {
			t.Fatalf("ParseLanClientValue(%q) unexpected error: %v", tc.raw, err)
		}
		if gotVal != tc.wantVal || gotType != tc.wantType {
			t.Fatalf("ParseLanClientValue(%q) = (%q, %q), want (%q, %q)", tc.raw, gotVal, gotType, tc.wantVal, tc.wantType)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff",
		"01:00:5e:00:00:01", // multicast MAC
		"aa:bb:cc:dd:ee",
		"0.0.0.0",
		"0.0.0.0/0",
		"224.0.0.1",
		"224.0.0.0/4",
		"::",
		"::/0",
		"ff02::1",
		"fe80::1%br-lan",
		"192.168.2.10; rm -rf /",
		"-j ACCEPT",
		"not-an-address",
	}
	for _, raw := range invalidCases {
		if val, typ, err := ParseLanClientValue(raw); err == nil {
			t.Fatalf("ParseLanClientValue(%q) = (%q, %q), want error", raw, val, typ)
		}
	}
}

func TestNormalizeAndPersistTproxyLanClients(t *testing.T) {
	dir := t.TempDir()
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() {
		_ = db.Close()
		conf.SetConfig(prev)
	})
	cfg := prev
	cfg.Config = dir
	conf.SetConfig(cfg)
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}

	// Default when unset.
	got := GetTproxyLanClients()
	if got.Mode != LanClientFilterAll || len(got.Entries) != 0 {
		t.Fatalf("default = %+v, want mode=all empty entries", got)
	}

	// Reject invalid mode.
	if err := SetTproxyLanClients(TproxyLanClients{Mode: "bogus"}); err == nil {
		t.Fatal("expected error for invalid mode")
	}

	// Reject duplicates after canonicalization.
	if err := SetTproxyLanClients(TproxyLanClients{
		Mode: LanClientFilterAllow,
		Entries: []LanClientEntry{
			{Value: "aa-bb-cc-dd-ee-ff", Enabled: true},
			{Value: "AA:BB:CC:DD:EE:FF", Enabled: false},
		},
	}); err == nil {
		t.Fatal("expected error for duplicate canonical MAC")
	}

	// Reject control characters and overly long notes.
	if err := SetTproxyLanClients(TproxyLanClients{
		Mode: LanClientFilterAllow,
		Entries: []LanClientEntry{
			{Value: "192.168.2.10", Note: "bad\nnote", Enabled: true},
		},
	}); err == nil {
		t.Fatal("expected error for control character in note")
	}
	if err := SetTproxyLanClients(TproxyLanClients{
		Mode: LanClientFilterAllow,
		Entries: []LanClientEntry{
			{Value: "192.168.2.10", Note: strings.Repeat("a", MaxLanClientNoteRunes+1), Enabled: true},
		},
	}); err == nil {
		t.Fatal("expected error for overly long note")
	}

	// Valid persistence and round-trip.
	want := TproxyLanClients{
		Mode: LanClientFilterAllow,
		Entries: []LanClientEntry{
			{Value: "a4-83-e7-2b-91-04", Note: "  MacBook Pro ", Enabled: true},
			{Value: "192.168.2.50", Note: "FN-NAS", Enabled: false},
			{Value: "192.168.2.129/25", Note: "Lab subnet", Enabled: true},
		},
	}
	if err := SetTproxyLanClients(want); err != nil {
		t.Fatalf("SetTproxyLanClients: %v", err)
	}
	got = GetTproxyLanClients()
	if got.Mode != LanClientFilterAllow || len(got.Entries) != 3 {
		t.Fatalf("persisted = %+v", got)
	}
	if got.Entries[0].Value != "A4:83:E7:2B:91:04" || got.Entries[0].Type != LanClientTypeMAC || got.Entries[0].Note != "MacBook Pro" || !got.Entries[0].Enabled {
		t.Fatalf("entry 0 = %+v", got.Entries[0])
	}
	if got.Entries[1].Value != "192.168.2.50" || got.Entries[1].Type != LanClientTypeIPv4 || got.Entries[1].Enabled {
		t.Fatalf("entry 1 = %+v", got.Entries[1])
	}
	if got.Entries[2].Value != "192.168.2.128/25" || got.Entries[2].Type != LanClientTypeCIDR || !got.Entries[2].Enabled {
		t.Fatalf("entry 2 = %+v", got.Entries[2])
	}
	active := got.ActiveEntries()
	if len(active) != 2 {
		t.Fatalf("ActiveEntries len = %d, want 2", len(active))
	}

	// Corrupt DB row fails safe to "all" and strips unsafe entries.
	if err := db.Set("system", "tproxyLanClients", map[string]any{
		"mode": "unknown",
		"entries": []map[string]any{
			{"value": "192.168.2.1; whoami", "enabled": true},
			{"value": "192.168.2.10", "enabled": true},
		},
	}); err != nil {
		t.Fatalf("seed corrupt row: %v", err)
	}
	got = GetTproxyLanClients()
	if got.Mode != LanClientFilterAll || len(got.Entries) != 1 || got.Entries[0].Value != "192.168.2.10" {
		t.Fatalf("corrupt recovery = %+v", got)
	}
}
