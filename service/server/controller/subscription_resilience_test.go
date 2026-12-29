package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
)

func setupSubscriptionControllerTest(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	env := conf.GetEnvironmentConfig()
	old := env.Config
	env.Config = t.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		env.Config = old
	})

	r := gin.New()
	r.POST("/api/import", PostImport)
	r.PUT("/api/subscription", PutSubscription)
	r.PATCH("/api/subscription", PatchSubscription)
	r.GET("/api/subscription/snapshots", GetSubscriptionSnapshots)
	r.POST("/api/subscription/rollback", PostSubscriptionRollback)
	r.PUT("/api/setting", PutSetting)
	return r
}

func doJSONReq(t *testing.T, r *gin.Engine, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s %s invalid json: %v (%s)", method, path, err, rec.Body.String())
	}
	return rec.Code, resp
}

func TestSubscriptionOfflineImportSnapshotsRollbackAndSettingValidation(t *testing.T) {
	r := setupSubscriptionControllerTest(t)

	// 1. Offline import via POST /api/import with content
	yamlV1 := `proxies:
  - {name: N1, type: trojan, server: n1.example.test, port: 443, password: p1, sni: n1.example.test}
  - {name: N2, type: trojan, server: n2.example.test, port: 443, password: p2, sni: n2.example.test}
  - {name: N3, type: trojan, server: n3.example.test, port: 443, password: p3, sni: n3.example.test}
  - {name: N4, type: trojan, server: n4.example.test, port: 443, password: p4, sni: n4.example.test}
  - {name: N5, type: trojan, server: n5.example.test, port: 443, password: p5, sni: n5.example.test}
`
	_, resp := doJSONReq(t, r, http.MethodPost, "/api/import", map[string]any{
		"kind":      "subscription",
		"content":   yamlV1,
		"remarks":   "OfflineDemo",
		"temporary": true,
	})
	if resp["code"] != "SUCCESS" {
		t.Fatalf("offline import failed: %+v", resp)
	}
	data := resp["data"].(map[string]any)
	fetchMeta := data["fetchMeta"].(map[string]any)
	if fetchMeta["route"] != "offline" || int(fetchMeta["nodeCount"].(float64)) != 5 {
		t.Fatalf("unexpected fetchMeta: %+v", fetchMeta)
	}

	// 2. Suspicious overwrite (5 -> 1) returns SUBSCRIPTION_SUSPICIOUS_UPDATE
	yamlSuspicious := `proxies:
  - {name: "订阅已过期，请前往官网重新开启", type: trojan, server: 127.0.0.1, port: 443, password: p1, sni: example.test}
`
	_, resp = doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
		"_type":   "subscription",
		"id":      1,
		"content": yamlSuspicious,
	})
	if resp["code"] != "FAIL" || resp["errorCode"] != "SUBSCRIPTION_SUSPICIOUS_UPDATE" {
		t.Fatalf("expected SUBSCRIPTION_SUSPICIOUS_UPDATE, got %+v", resp)
	}

	// 3. Force overwrite creates a snapshot of the 5 nodes
	_, resp = doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
		"_type":          "subscription",
		"id":             1,
		"content":        yamlSuspicious,
		"forceOverwrite": true,
	})
	if resp["code"] != "SUCCESS" {
		t.Fatalf("force overwrite failed: %+v", resp)
	}

	// 4. List snapshots and rollback
	_, resp = doJSONReq(t, r, http.MethodGet, "/api/subscription/snapshots?id="+strconv.Itoa(1), nil)
	if resp["code"] != "SUCCESS" {
		t.Fatalf("list snapshots failed: %+v", resp)
	}
	snaps := resp["data"].(map[string]any)["snapshots"].([]any)
	if len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot, got %+v", snaps)
	}
	snapID := int64(snaps[0].(map[string]any)["id"].(float64))

	_, resp = doJSONReq(t, r, http.MethodPost, "/api/subscription/rollback", map[string]any{
		"id":         1,
		"snapshotId": snapID,
	})
	if resp["code"] != "SUCCESS" {
		t.Fatalf("rollback failed: %+v", resp)
	}
	if got := len(configure.GetSubscription(0).Servers); got != 5 {
		t.Fatalf("expected 5 restored servers, got %d", got)
	}

	// 5. PUT /api/subscription with explicit empty userAgent clears a saved per-sub UA
	sub := configure.GetSubscription(0)
	sub.UserAgent = configure.SubscriptionUAClashMeta
	if err := configure.SetSubscription(0, sub); err != nil {
		t.Fatal(err)
	}
	_, resp = doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
		"_type":     "subscription",
		"id":        1,
		"content":   yamlV1,
		"userAgent": "",
	})
	if resp["code"] != "SUCCESS" {
		t.Fatalf("clearing userAgent via PUT /api/subscription failed: %+v", resp)
	}
	if got := configure.GetSubscription(0).UserAgent; got != "" {
		t.Fatalf("expected cleared userAgent, got %q", got)
	}

	// 6. PUT /api/setting rejects invalid UA with control characters
	code, resp := doJSONReq(t, r, http.MethodPut, "/api/setting", map[string]any{
		"subscriptionUserAgent": "bad\r\nInjected: 1",
	})
	if code == http.StatusOK && resp["code"] == "SUCCESS" {
		t.Fatalf("expected invalid UA to be rejected, got status=%d resp=%+v", code, resp)
	}

	// 7. Invalid fetchMode / proxyModeWhenSubscribe are rejected with FAIL/BAD_REQUEST.
	_, resp = doJSONReq(t, r, http.MethodPut, "/api/setting", map[string]any{
		"proxyModeWhenSubscribe": "proyx",
	})
	if resp["code"] != "FAIL" || resp["errorCode"] != "BAD_REQUEST" {
		t.Fatalf("PUT /api/setting invalid proxyModeWhenSubscribe = %+v, want FAIL/BAD_REQUEST", resp)
	}
	_, resp = doJSONReq(t, r, http.MethodPost, "/api/import", map[string]any{
		"kind":      "subscription",
		"url":       "http://127.0.0.1:1/sub",
		"fetchMode": "proyx",
	})
	if resp["code"] != "FAIL" || resp["errorCode"] != "BAD_REQUEST" {
		t.Fatalf("POST /api/import invalid fetchMode = %+v, want FAIL/BAD_REQUEST", resp)
	}
	_, resp = doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
		"_type":     "subscription",
		"id":        1,
		"fetchMode": "proyx",
	})
	if resp["code"] != "FAIL" || resp["errorCode"] != "BAD_REQUEST" {
		t.Fatalf("PUT /api/subscription invalid fetchMode = %+v, want FAIL/BAD_REQUEST", resp)
	}
}

