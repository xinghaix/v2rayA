package configure

import (
	"testing"
)

func TestOutboundStickySettingsPersistenceAndExplicitZero(t *testing.T) {
	resetOutboundsForTest(t)
	if err := AddOutbound("JP"); err != nil {
		t.Fatalf("AddOutbound: %v", err)
	}

	zero := 0
	wins := 5
	slp := OutboundSetting{
		ProbeURL:      "https://example.com/204",
		ProbeInterval: "30s",
		Type:          StickyLeastPing,
		StickyLeastPing: &StickyLeastPingSetting{
			ToleranceMs:     &zero,
			ConsecutiveWins: &wins,
			MinDwellMinutes: &zero,
		},
	}
	if err := SetOutboundSetting("JP", slp); err != nil {
		t.Fatalf("SetOutboundSetting: %v", err)
	}
	got := GetOutboundSetting("JP")
	if !got.Equal(slp) {
		t.Fatalf("got %+v, want %+v", got, slp)
	}
	if *got.StickyLeastPing.ToleranceMs != 0 || *got.StickyLeastPing.MinDwellMinutes != 0 {
		t.Fatalf("explicit zero overwritten: %+v", got.StickyLeastPing)
	}

	failures := 4
	autoSuccess := 6
	manualSuccess := 8
	adv := 45
	sf := OutboundSetting{
		ProbeURL:      "https://example.com/204",
		ProbeInterval: "60s",
		Type:          StickyFailover,
		StickyFailover: &StickyFailoverSetting{
			PreferredNode:       "socks5://127.0.0.1:1080#jp-iepl",
			ConsecutiveFailures: &failures,
			AutoRecovery: &FailoverRecoverySetting{
				Mode:                 FailoverRecoveryKeep,
				ConsecutiveSuccesses: &autoSuccess,
				MinDwellMinutes:      &zero,
				LatencyAdvantageMs:   &adv,
			},
			ManualRecovery: &FailoverRecoverySetting{
				Mode:                 FailoverRecoveryFaster,
				ConsecutiveSuccesses: &manualSuccess,
				MinDwellMinutes:      &zero,
				LatencyAdvantageMs:   &adv,
			},
		},
	}
	if err := SetOutboundSetting("JP", sf); err != nil {
		t.Fatalf("SetOutboundSetting failover: %v", err)
	}
	got = GetOutboundSetting("JP")
	if !got.Equal(sf) {
		t.Fatalf("failover round-trip mismatch: got %+v, want %+v", got, sf)
	}

	// Cross-restart sticky node persistence & cleanup on RemoveOutbound.
	if err := SetOutboundStickyNode("JP", "socks5://127.0.0.1:1080#jp-02"); err != nil {
		t.Fatalf("SetOutboundStickyNode: %v", err)
	}
	if gotLink := GetOutboundStickyNode("JP"); gotLink != "socks5://127.0.0.1:1080#jp-02" {
		t.Fatalf("GetOutboundStickyNode = %q", gotLink)
	}
	if err := RemoveOutbound("JP"); err != nil {
		t.Fatalf("RemoveOutbound: %v", err)
	}
	if gotLink := GetOutboundStickyNode("JP"); gotLink != "" {
		t.Fatalf("expected stickyNode cleared on RemoveOutbound, got %q", gotLink)
	}
}
