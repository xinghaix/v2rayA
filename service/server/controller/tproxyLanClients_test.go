package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/netTools"
	"github.com/v2rayA/v2rayA/db/configure"
)

func callLanClients(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/tproxyLanClients", GetTproxyLanClients)
	r.PUT("/api/tproxyLanClients", PutTproxyLanClients)
	r.GET("/api/tproxyLanClients/neighbors", GetTproxyLanNeighbors)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestTproxyLanClientsCRUDReloadAndRollback(t *testing.T) {
	resetSetting(t)
	_ = configure.SetTproxyLanClients(configure.DefaultTproxyLanClients())

	reloadCalls := 0
	var reloadErr error
	prevReload := reloadTransparentProxyRulesFn
	reloadTransparentProxyRulesFn = func() error {
		reloadCalls++
		return reloadErr
	}
	t.Cleanup(func() { reloadTransparentProxyRulesFn = prevReload })

	// Initial GET returns mode=all, entries=[].
	rec := callLanClients(t, http.MethodGet, "/api/tproxyLanClients", "")
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("GET failed: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"mode":"all"`) || !strings.Contains(rec.Body.String(), `"proxyLocal":true`) || !strings.Contains(rec.Body.String(), `"entries":[]`) {
		t.Fatalf("unexpected initial GET body: %s", rec.Body.String())
	}

	// Invalid payload returns FAIL/BAD_REQUEST and does not trigger reload.
	rec = callLanClients(t, http.MethodPut, "/api/tproxyLanClients", `{"mode":"allow","entries":[{"value":"bad-mac","enabled":true}]}`)
	if code, _ := codeOf(t, rec); code != common.FAIL || !strings.Contains(rec.Body.String(), `"BAD_REQUEST"`) {
		t.Fatalf("expected FAIL/BAD_REQUEST, got %s", rec.Body.String())
	}
	if reloadCalls != 0 {
		t.Fatalf("reload called on invalid payload: %d", reloadCalls)
	}

	// Valid PUT normalizes MAC/CIDR, defaults allow proxyLocal=false, persists, and triggers reload once.
	rec = callLanClients(t, http.MethodPut, "/api/tproxyLanClients", `{
		"mode":"allow",
		"entries":[
			{"value":"a4-83-e7-2b-91-04","note":"MacBook","enabled":true},
			{"value":"192.168.2.50/24","note":"LAN","enabled":false}
		]
	}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("valid PUT failed: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"proxyLocal":false`) {
		t.Fatalf("expected allow default proxyLocal=false in response, got %s", rec.Body.String())
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1", reloadCalls)
	}
	stored := configure.GetTproxyLanClients()
	if stored.Mode != configure.LanClientFilterAllow || stored.ShouldProxyLocal() || len(stored.Entries) != 2 ||
		stored.Entries[0].Value != "A4:83:E7:2B:91:04" || stored.Entries[0].Type != configure.LanClientTypeMAC ||
		stored.Entries[1].Value != "192.168.2.0/24" || stored.Entries[1].Type != configure.LanClientTypeCIDR {
		t.Fatalf("unexpected stored config: %+v", stored)
	}

	// Explicit proxyLocal=true persists cleanly.
	rec = callLanClients(t, http.MethodPut, "/api/tproxyLanClients", `{
		"mode":"allow",
		"proxyLocal":true,
		"entries":[{"value":"A4:83:E7:2B:91:04","enabled":true}]
	}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS || !strings.Contains(rec.Body.String(), `"proxyLocal":true`) {
		t.Fatalf("explicit proxyLocal=true failed: %s", rec.Body.String())
	}
	if !configure.GetTproxyLanClients().ShouldProxyLocal() {
		t.Fatalf("expected stored proxyLocal=true")
	}

	// Reload failure rolls back DB and attempts rule rollback.
	reloadErr = errors.New("xt_mac module missing")
	rec = callLanClients(t, http.MethodPut, "/api/tproxyLanClients", `{"mode":"deny","proxyLocal":false,"entries":[{"value":"192.168.2.66","enabled":true}]}`)
	if code, _ := codeOf(t, rec); code != common.FAIL {
		t.Fatalf("expected FAIL on reload error, got %s", rec.Body.String())
	}
	if reloadCalls != 4 { // 2 prior + 1 failing apply + 1 rollback restore
		t.Fatalf("reloadCalls = %d, want 4", reloadCalls)
	}
	rolledBack := configure.GetTproxyLanClients()
	if rolledBack.Mode != configure.LanClientFilterAllow || !rolledBack.ShouldProxyLocal() || len(rolledBack.Entries) != 1 {
		t.Fatalf("config not rolled back: %+v", rolledBack)
	}
}

func TestGetTproxyLanNeighbors(t *testing.T) {
	prevDiscover := discoverLanNeighborsFn
	discoverLanNeighborsFn = func(context.Context) ([]netTools.LanNeighbor, bool, error) {
		return []netTools.LanNeighbor{
			{
				IP:       "192.168.2.131",
				IPv6:     "2408:824e:148:1e00::131",
				MAC:      "6A:07:6A:3D:14:C6",
				Hostname: "Watch",
				Iface:    "br-lan",
				State:    "reachable",
				Source:   "both",
			},
		}, true, nil
	}
	t.Cleanup(func() { discoverLanNeighborsFn = prevDiscover })

	rec := callLanClients(t, http.MethodGet, "/api/tproxyLanClients/neighbors", "")
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("GET neighbors failed: %s", rec.Body.String())
	}
	var env struct {
		Data struct {
			Supported bool                   `json:"supported"`
			Neighbors []netTools.LanNeighbor `json:"neighbors"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !env.Data.Supported || len(env.Data.Neighbors) != 1 || env.Data.Neighbors[0].Hostname != "Watch" {
		t.Fatalf("unexpected neighbors response: %+v", env.Data)
	}
}
