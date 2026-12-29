package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
)

func TestPutOutboundStrategySettings(t *testing.T) {
	previous := configure.GetOutboundSetting("proxy")
	t.Cleanup(func() { _ = configure.SetOutboundSetting("proxy", previous) })
	for _, tc := range []struct {
		name, strategy, url, interval string
		valid                         bool
	}{
		{"leastping", "leastping", "https://example.com", "60s", true},
		{"leastload", "leastload", "https://example.com", "60s", true},
		{"roundrobin", "roundrobin", "https://example.com", "60s", true},
		{"random", "random", "https://example.com", "60s", true},
		{"unknown strategy", "unknown", "https://example.com", "60s", false},
		{"empty strategy", "", "https://example.com", "60s", false},
		{"unsupported scheme", "random", "file:///probe", "60s", false},
		{"missing host", "random", "https:///probe", "60s", false},
		{"invalid URL", "random", "http://%", "60s", false},
		{"invalid interval", "random", "https://example.com", "invalid", false},
		{"short interval", "random", "https://example.com", "0s", false},
		{"long interval", "random", "https://example.com", "9000h", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := configure.GetOutboundSetting("proxy")
			setting := configure.OutboundSetting{
				Type: configure.ObservatoryType(tc.strategy), ProbeURL: tc.url, ProbeInterval: tc.interval,
			}
			body, err := json.Marshal(gin.H{"outbound": "proxy", "setting": setting})
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodPut, "/outbound", bytes.NewReader(body))
			ctx.Request.Header.Set("Content-Type", "application/json")
			PutOutbound(ctx)
			var response struct{ Code common.Code }
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			wantCode, wantSetting := common.Code(common.FAIL), before
			if tc.valid {
				wantCode, wantSetting = common.SUCCESS, setting
			}
			if response.Code != wantCode {
				t.Fatalf("unexpected response: %s", recorder.Body.String())
			}
			if got := configure.GetOutboundSetting("proxy"); got != wantSetting {
				t.Fatalf("stored setting = %+v, want %+v", got, wantSetting)
			}
		})
	}
}

func TestPutAndGetOutboundStickyStrategies(t *testing.T) {
	previous := configure.GetOutboundSetting("proxy")
	previousSticky := configure.GetOutboundStickyNode("proxy")
	t.Cleanup(func() {
		_ = configure.SetOutboundSetting("proxy", previous)
		_ = configure.SetOutboundStickyNode("proxy", previousSticky)
	})

	intPtr := func(v int) *int { return &v }
	put := func(setting configure.OutboundSetting) common.Code {
		body, err := json.Marshal(gin.H{"outbound": "proxy", "setting": setting})
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodPut, "/outbound", bytes.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		PutOutbound(ctx)
		var response struct{ Code common.Code }
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response.Code
	}

	// Minimal stickyleastping fills recommended defaults.
	if code := put(configure.OutboundSetting{
		Type: configure.StickyLeastPing, ProbeURL: "https://example.com", ProbeInterval: "60s",
	}); code != common.SUCCESS {
		t.Fatalf("minimal stickyleastping failed: %v", code)
	}
	got := configure.GetOutboundSetting("proxy")
	if got.StickyLeastPing == nil || *got.StickyLeastPing.ToleranceMs != 30 ||
		*got.StickyLeastPing.ConsecutiveWins != 3 || *got.StickyLeastPing.MinDwellMinutes != 10 {
		t.Fatalf("expected defaults, got %+v", got.StickyLeastPing)
	}

	// Seed a stickyNode, then change strategy to stickyfailover -> clears stickyNode.
	_ = configure.SetOutboundStickyNode("proxy", "socks5://127.0.0.1:1080#a")
	if code := put(configure.OutboundSetting{
		Type: configure.StickyFailover, ProbeURL: "https://example.com", ProbeInterval: "60s",
		StickyFailover: &configure.StickyFailoverSetting{
			PreferredNode:       "socks5://127.0.0.1:1080#b",
			ConsecutiveFailures: intPtr(2),
			ManualRecovery: &configure.FailoverRecoverySetting{
				Mode:                 configure.FailoverRecoveryFaster,
				ConsecutiveSuccesses: intPtr(4),
				MinDwellMinutes:      intPtr(0),
				LatencyAdvantageMs:   intPtr(25),
			},
		},
	}); code != common.SUCCESS {
		t.Fatalf("valid stickyfailover failed: %v", code)
	}
	if sticky := configure.GetOutboundStickyNode("proxy"); sticky != "" {
		t.Fatalf("expected stickyNode cleared on strategy switch, got %q", sticky)
	}

	// Invalid sticky parameters must be rejected without mutating stored config.
	beforeInvalid := configure.GetOutboundSetting("proxy")
	for _, invalid := range []configure.OutboundSetting{
		{
			Type: configure.StickyLeastPing, ProbeURL: "https://example.com", ProbeInterval: "60s",
			StickyLeastPing: &configure.StickyLeastPingSetting{ToleranceMs: intPtr(2001)},
		},
		{
			Type: configure.StickyLeastPing, ProbeURL: "https://example.com", ProbeInterval: "60s",
			StickyLeastPing: &configure.StickyLeastPingSetting{ConsecutiveWins: intPtr(0)},
		},
		{
			Type: configure.StickyLeastPing, ProbeURL: "https://example.com", ProbeInterval: "60s",
			StickyLeastPing: &configure.StickyLeastPingSetting{MinDwellMinutes: intPtr(1441)},
		},
		{
			Type: configure.StickyFailover, ProbeURL: "https://example.com", ProbeInterval: "60s",
			StickyFailover: &configure.StickyFailoverSetting{ConsecutiveFailures: intPtr(11)},
		},
		{
			Type: configure.StickyFailover, ProbeURL: "https://example.com", ProbeInterval: "60s",
			StickyFailover: &configure.StickyFailoverSetting{
				AutoRecovery: &configure.FailoverRecoverySetting{Mode: "bogus"},
			},
		},
		{
			Type: configure.StickyFailover, ProbeURL: "https://example.com", ProbeInterval: "60s",
			StickyFailover: &configure.StickyFailoverSetting{
				ManualRecovery: &configure.FailoverRecoverySetting{Mode: configure.FailoverRecoveryFaster, LatencyAdvantageMs: intPtr(0)},
			},
		},
	} {
		if code := put(invalid); code != common.FAIL {
			t.Fatalf("expected FAIL for %+v, got %v", invalid, code)
		}
		if after := configure.GetOutboundSetting("proxy"); !after.Equal(beforeInvalid) {
			t.Fatalf("invalid update mutated stored setting: %+v", after)
		}
	}

	// GET /outbound includes setting and members array.
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/outbound?outbound=proxy", nil)
	GetOutbound(ctx)
	var getResp struct {
		Code common.Code
		Data struct {
			Setting configure.OutboundSetting `json:"setting"`
			Members []OutboundMemberOption    `json:"members"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &getResp); err != nil {
		t.Fatal(err)
	}
	if getResp.Code != common.SUCCESS || !getResp.Data.Setting.Equal(beforeInvalid) || getResp.Data.Members == nil {
		t.Fatalf("unexpected GET /outbound response: %s", recorder.Body.String())
	}
}

