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

type outboundsAPIResp struct {
	Code common.Code `json:"code"`
	Data struct {
		Outbounds         []string `json:"outbounds"`
		ActiveOutbound    string   `json:"activeOutbound"`
		EffectiveOutbound string   `json:"effectiveOutbound"`
		OutboundRev       uint64   `json:"outboundRev"`
	} `json:"data"`
}

func resetControllerOutbounds(t *testing.T) {
	t.Helper()
	for _, name := range configure.GetOutbounds() {
		_ = configure.ClearConnects(name)
		if name != configure.DefaultOutboundName {
			_ = configure.RemoveOutbound(name)
		}
	}
	_ = configure.InitDefaultOutbound()
	_ = configure.ResetActiveOutbound()
	t.Cleanup(func() {
		for _, name := range configure.GetOutbounds() {
			_ = configure.ClearConnects(name)
			if name != configure.DefaultOutboundName {
				_ = configure.RemoveOutbound(name)
			}
		}
		_ = configure.ResetActiveOutbound()
	})
}

func callOutboundHandler(t *testing.T, method, path string, body any, handler gin.HandlerFunc) (int, outboundsAPIResp) {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(method, path, reader)
	ctx.Request.Header.Set("Content-Type", "application/json")
	handler(ctx)
	var resp outboundsAPIResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response %s: %v", rec.Body.String(), err)
	}
	return rec.Code, resp
}

func TestOutboundsActiveSwitchGreenfieldAndDelete(t *testing.T) {
	resetControllerOutbounds(t)

	// Initial blank state: default proxy, empty effective outbound.
	_, initResp := callOutboundHandler(t, http.MethodGet, "/outbounds", nil, GetOutbounds)
	if initResp.Code != common.SUCCESS || initResp.Data.ActiveOutbound != "proxy" || initResp.Data.EffectiveOutbound != "" {
		t.Fatalf("unexpected initial outbounds response: %+v", initResp)
	}
	rev0 := initResp.Data.OutboundRev

	// Blank-state creation of first custom group auto-activates it.
	_, postFirst := callOutboundHandler(t, http.MethodPost, "/outbound", gin.H{"outbound": "PROXY-JP"}, PostOutbound)
	if postFirst.Code != common.SUCCESS || postFirst.Data.ActiveOutbound != "PROXY-JP" || postFirst.Data.OutboundRev <= rev0 {
		t.Fatalf("blank first PostOutbound should auto-activate PROXY-JP: %+v", postFirst)
	}

	// Second group creation must NOT steal activeOutbound.
	_, postSecond := callOutboundHandler(t, http.MethodPost, "/outbound", gin.H{"outbound": "PROXY_US"}, PostOutbound)
	if postSecond.Code != common.SUCCESS || postSecond.Data.ActiveOutbound != "PROXY-JP" {
		t.Fatalf("second PostOutbound stole activeOutbound: %+v", postSecond)
	}

	// Switch active outbound via PUT /outboundActive (core stopped -> persists without error).
	_, putResp := callOutboundHandler(t, http.MethodPut, "/outboundActive", gin.H{"outbound": "PROXY_US"}, PutOutboundActive)
	if putResp.Code != common.SUCCESS || putResp.Data.ActiveOutbound != "PROXY_US" || putResp.Data.OutboundRev <= postSecond.Data.OutboundRev {
		t.Fatalf("PutOutboundActive(PROXY_US) failed: %+v", putResp)
	}

	// Reject unknown & reserved non-group names.
	for _, bad := range []string{"", "NO_SUCH_GROUP", "direct", "block"} {
		_, badResp := callOutboundHandler(t, http.MethodPut, "/outboundActive", gin.H{"outbound": bad}, PutOutboundActive)
		if badResp.Code != common.FAIL {
			t.Fatalf("PutOutboundActive(%q) = %+v, want FAIL", bad, badResp)
		}
	}
	if got := configure.GetActiveOutbound(); got != "PROXY_US" {
		t.Fatalf("failed PutOutboundActive mutated stored active outbound to %q", got)
	}

	// Deleting active outbound resets active to "proxy".
	_, delResp := callOutboundHandler(t, http.MethodDelete, "/outbound", gin.H{"outbound": "PROXY_US"}, DeleteOutbound)
	if delResp.Code != common.SUCCESS || delResp.Data.ActiveOutbound != "proxy" || delResp.Data.OutboundRev <= putResp.Data.OutboundRev {
		t.Fatalf("DeleteOutbound(active) did not reset to proxy: %+v", delResp)
	}
}

func TestInFlightSnapshotShieldsUncommittedActiveOutbound(t *testing.T) {
	resetControllerOutbounds(t)
	if err := configure.AddOutbound("JP"); err != nil {
		t.Fatal(err)
	}
	prevRev := currentOutboundStatus().rev

	end := beginOutboundInFlight("proxy", "proxy")
	defer end(false)

	// Simulate mid-reload uncommitted DB write before reload succeeds or rolls back.
	if err := configure.SetActiveOutbound("JP"); err != nil {
		t.Fatal(err)
	}
	_, midResp := callOutboundHandler(t, http.MethodGet, "/outbounds", nil, GetOutbounds)
	if midResp.Data.ActiveOutbound != "proxy" || midResp.Data.EffectiveOutbound != "proxy" || midResp.Data.OutboundRev != prevRev {
		t.Fatalf("GET /outbounds leaked uncommitted in-flight state: %+v", midResp)
	}

	// Once committed, GET reflects the new state and bumped rev.
	end(true)
	_, afterResp := callOutboundHandler(t, http.MethodGet, "/outbounds", nil, GetOutbounds)
	if afterResp.Data.ActiveOutbound != "JP" || afterResp.Data.OutboundRev != prevRev+1 {
		t.Fatalf("after commit GET /outbounds = %+v", afterResp)
	}
}

func TestGetTouchIncludesActiveOutboundAndRev(t *testing.T) {
	resetControllerOutbounds(t)
	if err := configure.AddOutbound("JP"); err != nil {
		t.Fatal(err)
	}
	if err := configure.SetActiveOutbound("JP"); err != nil {
		t.Fatal(err)
	}
	bumpOutboundRev()

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/touch", nil)
	GetTouch(ctx)

	var resp struct {
		Code common.Code `json:"code"`
		Data struct {
			ActiveOutbound    string `json:"activeOutbound"`
			EffectiveOutbound string `json:"effectiveOutbound"`
			OutboundRev       uint64 `json:"outboundRev"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode touch response: %v", err)
	}
	if resp.Code != common.SUCCESS || resp.Data.ActiveOutbound != "JP" || resp.Data.OutboundRev == 0 {
		t.Fatalf("unexpected GetTouch active fields: %+v", resp)
	}
}
