package configure

import (
	"testing"
)

func resetOutboundsForTest(t *testing.T) {
	t.Helper()
	for _, name := range GetOutbounds() {
		_ = ClearConnects(name)
		if name != DefaultOutboundName {
			_ = RemoveOutbound(name)
		}
	}
	_ = InitDefaultOutbound()
	_ = ResetActiveOutbound()
	t.Cleanup(func() {
		for _, name := range GetOutbounds() {
			_ = ClearConnects(name)
			if name != DefaultOutboundName {
				_ = RemoveOutbound(name)
			}
		}
		_ = ResetActiveOutbound()
	})
}

func TestActiveOutboundPersistenceAndValidation(t *testing.T) {
	resetOutboundsForTest(t)

	if got := GetActiveOutbound(); got != DefaultOutboundName {
		t.Fatalf("default active outbound = %q, want %q", got, DefaultOutboundName)
	}
	if !IsBlankOutboundState() {
		t.Fatal("expected IsBlankOutboundState() to be true on clean DB")
	}

	if err := AddOutbound("PROXY-JP"); err != nil {
		t.Fatalf("AddOutbound(PROXY-JP): %v", err)
	}
	if IsBlankOutboundState() {
		t.Fatal("expected IsBlankOutboundState() to be false once a custom outbound exists")
	}

	if err := SetActiveOutbound("PROXY-JP"); err != nil {
		t.Fatalf("SetActiveOutbound(PROXY-JP): %v", err)
	}
	if got := GetActiveOutbound(); got != "PROXY-JP" {
		t.Fatalf("GetActiveOutbound() = %q, want PROXY-JP", got)
	}

	for _, invalid := range []string{"", " ", " PROXY-JP ", "direct", "block", "NON_EXISTENT"} {
		if err := SetActiveOutbound(invalid); err == nil {
			t.Fatalf("SetActiveOutbound(%q) succeeded, want error", invalid)
		}
	}

	if err := RemoveOutbound("PROXY-JP"); err != nil {
		t.Fatalf("RemoveOutbound(PROXY-JP): %v", err)
	}
	if got := GetActiveOutbound(); got != DefaultOutboundName {
		t.Fatalf("after removing active outbound, GetActiveOutbound() = %q, want %q", got, DefaultOutboundName)
	}
	if raw := GetActiveOutboundRaw(); raw != DefaultOutboundName {
		t.Fatalf("after removing active outbound, GetActiveOutboundRaw() = %q, want explicit %q", raw, DefaultOutboundName)
	}
}

func TestAddOutboundRejectsReservedCaseVariants(t *testing.T) {
	resetOutboundsForTest(t)

	for _, reserved := range []string{"", "  ", "proxy", "PROXY", "Proxy", "direct", "DIRECT", "block", "BLOCK"} {
		if err := AddOutbound(reserved); err == nil {
			t.Fatalf("AddOutbound(%q) succeeded, want error", reserved)
		}
	}
	for _, valid := range []string{"PROXY-JP", "PROXY_US"} {
		if err := AddOutbound(valid); err != nil {
			t.Fatalf("AddOutbound(%q) failed: %v", valid, err)
		}
	}
}

func TestResolveEffectiveOutboundFallbackPriority(t *testing.T) {
	resetOutboundsForTest(t)

	if err := AddOutbound("PROXY-JP"); err != nil {
		t.Fatal(err)
	}
	if err := AddOutbound("PROXY_US"); err != nil {
		t.Fatal(err)
	}

	// Pure map key existence check (not bool truthiness).
	order := []string{"proxy", "PROXY-JP", "PROXY_US"}
	if got := ResolveEffectiveOutboundForAvailable("PROXY-JP", map[string]struct{}{"proxy": {}, "PROXY-JP": {}}, order); got != "PROXY-JP" {
		t.Fatalf("preferred available = %q, want PROXY-JP", got)
	}
	if got := ResolveEffectiveOutboundForAvailable("PROXY-JP", map[string]struct{}{"proxy": {}, "PROXY_US": {}}, order); got != "proxy" {
		t.Fatalf("fallback to proxy = %q, want proxy", got)
	}
	if got := ResolveEffectiveOutboundForAvailable("PROXY-JP", map[string]struct{}{"PROXY_US": {}}, order); got != "PROXY_US" {
		t.Fatalf("fallback to first available = %q, want PROXY_US", got)
	}
	if got := ResolveEffectiveOutboundForAvailable("PROXY-JP", map[string]struct{}{}, order); got != "" {
		t.Fatalf("all empty = %q, want empty", got)
	}

	// DB-backed resolution.
	if got := ResolveEffectiveOutbound(); got != "" {
		t.Fatalf("ResolveEffectiveOutbound() with no connections = %q, want empty", got)
	}
	if err := SetActiveOutbound("PROXY-JP"); err != nil {
		t.Fatal(err)
	}
	if err := AddConnect(NodeRef{TYPE: ServerType, ID: 1, Outbound: "PROXY_US"}); err != nil {
		t.Fatal(err)
	}
	if got := ResolveEffectiveOutbound(); got != "PROXY_US" {
		t.Fatalf("active & proxy empty -> %q, want PROXY_US", got)
	}
	if err := AddConnect(NodeRef{TYPE: ServerType, ID: 2, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	if got := ResolveEffectiveOutbound(); got != "proxy" {
		t.Fatalf("active empty, proxy non-empty -> %q, want proxy", got)
	}
	if err := AddConnect(NodeRef{TYPE: ServerType, ID: 3, Outbound: "PROXY-JP"}); err != nil {
		t.Fatal(err)
	}
	if got := ResolveEffectiveOutbound(); got != "PROXY-JP" {
		t.Fatalf("active non-empty -> %q, want PROXY-JP", got)
	}
}

func TestRestoreOutbound(t *testing.T) {
	resetOutboundsForTest(t)

	if err := AddOutbound("JP"); err != nil {
		t.Fatal(err)
	}
	setting := OutboundSetting{
		ProbeURL:      "https://example.test/204",
		ProbeInterval: "30s",
		Type:          RoundRobin,
	}
	if err := SetOutboundSetting("JP", setting); err != nil {
		t.Fatal(err)
	}
	members := NewNodeRefs([]*NodeRef{{TYPE: ServerType, ID: 1, Outbound: "JP"}})
	if err := OverwriteConnects(members); err != nil {
		t.Fatal(err)
	}
	if err := SetActiveOutbound("JP"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveOutbound("JP"); err != nil {
		t.Fatal(err)
	}

	if err := RestoreOutbound("JP", setting, members, "JP"); err != nil {
		t.Fatalf("RestoreOutbound: %v", err)
	}
	if got := GetActiveOutbound(); got != "JP" {
		t.Fatalf("restored active = %q, want JP", got)
	}
	if got := GetOutboundSetting("JP"); got != setting {
		t.Fatalf("restored setting = %+v, want %+v", got, setting)
	}
	if got := GetConnectedServersByOutbound("JP"); got == nil || got.Len() != 1 {
		t.Fatalf("restored members = %+v, want 1", got)
	}
}
