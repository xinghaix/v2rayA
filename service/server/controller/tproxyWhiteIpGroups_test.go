package controller

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
)

func callWhiteIpGroups(t *testing.T, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/tproxyWhiteIpGroups", GetTproxyWhiteIpGroups)
	r.PUT("/api/tproxyWhiteIpGroups", PutTproxyWhiteIpGroups)
	req := httptest.NewRequest(method, "/api/tproxyWhiteIpGroups", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestTproxyWhiteIpGroupsCRUDReloadAndRollback(t *testing.T) {
	resetSetting(t)
	if err := configure.SetTproxyWhiteIpGroups([]string{"PRIVATE"}, []string{}); err != nil {
		t.Fatalf("seed SetTproxyWhiteIpGroups: %v", err)
	}

	reloadCalls := 0
	var reloadErr error
	prevReload := reloadTransparentProxyRulesFn
	reloadTransparentProxyRulesFn = func() error {
		reloadCalls++
		return reloadErr
	}
	t.Cleanup(func() { reloadTransparentProxyRulesFn = prevReload })

	// GET returns seeded PRIVATE group and non-nil customIps slice.
	rec := callWhiteIpGroups(t, http.MethodGet, "")
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("GET failed: %s", rec.Body.String())
	}
	var env struct {
		Data configure.TproxyWhiteIpGroups `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal GET: %v", err)
	}
	if !reflect.DeepEqual(env.Data.CountryCodes, []string{"PRIVATE"}) || env.Data.CustomIps == nil || len(env.Data.CustomIps) != 0 {
		t.Fatalf("unexpected initial GET data: %+v", env.Data)
	}

	// Invalid payload returns FAIL/BAD_REQUEST and does not touch DB or trigger reload.
	rec = callWhiteIpGroups(t, http.MethodPut, `{"countryCodes":["PRIVATE"],"customIps":["0.0.0.0/0"]}`)
	if code, _ := codeOf(t, rec); code != common.FAIL || !strings.Contains(rec.Body.String(), `"BAD_REQUEST"`) {
		t.Fatalf("expected FAIL/BAD_REQUEST for /0 CIDR, got %s", rec.Body.String())
	}
	rec = callWhiteIpGroups(t, http.MethodPut, `{"countryCodes":["PRIVATE;id"],"customIps":[]}`)
	if code, _ := codeOf(t, rec); code != common.FAIL || !strings.Contains(rec.Body.String(), `"BAD_REQUEST"`) {
		t.Fatalf("expected FAIL/BAD_REQUEST for bad country code, got %s", rec.Body.String())
	}
	if reloadCalls != 0 {
		t.Fatalf("reloadCalls = %d on invalid input, want 0", reloadCalls)
	}

	// Valid PUT normalizes entries, persists to DB, and hot-reloads transparent proxy rules once.
	rec = callWhiteIpGroups(t, http.MethodPut, `{"countryCodes":["private","cn"],"customIps":["172.30.1.9/16","fd00:dead:beef::1/48"]}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("valid PUT failed: %s", rec.Body.String())
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1", reloadCalls)
	}
	stored := configure.GetTproxyWhiteIpGroups()
	if !reflect.DeepEqual(stored.CountryCodes, []string{"PRIVATE", "CN"}) ||
		!reflect.DeepEqual(stored.CustomIps, []string{"172.30.0.0/16", "fd00:dead:beef::/48"}) {
		t.Fatalf("unexpected stored config: %+v", stored)
	}

	// Clearing all built-in groups persists NONE sentinel and reloads live.
	rec = callWhiteIpGroups(t, http.MethodPut, `{"countryCodes":[],"customIps":[]}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("clear PUT failed: %s", rec.Body.String())
	}
	if reloadCalls != 2 {
		t.Fatalf("reloadCalls = %d, want 2", reloadCalls)
	}
	stored = configure.GetTproxyWhiteIpGroups()
	if !reflect.DeepEqual(stored.CountryCodes, []string{configure.TproxyWhiteIpNoneSentinel}) || len(stored.CustomIps) != 0 {
		t.Fatalf("unexpected cleared config: %+v", stored)
	}

	// Reload failure rolls back SQLite and triggers rule rollback restore.
	reloadErr = errors.New("ipset restore failed")
	rec = callWhiteIpGroups(t, http.MethodPut, `{"countryCodes":["PRIVATE","CLOUDFLARE"],"customIps":["10.20.0.0/16"]}`)
	if code, _ := codeOf(t, rec); code != common.FAIL {
		t.Fatalf("expected FAIL on reload error, got %s", rec.Body.String())
	}
	if reloadCalls != 4 { // 2 prior + 1 failing apply + 1 rollback restore
		t.Fatalf("reloadCalls = %d, want 4", reloadCalls)
	}
	rolledBack := configure.GetTproxyWhiteIpGroups()
	if !reflect.DeepEqual(rolledBack.CountryCodes, []string{configure.TproxyWhiteIpNoneSentinel}) || len(rolledBack.CustomIps) != 0 {
		t.Fatalf("config not rolled back: %+v", rolledBack)
	}
}
