package controller

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func TestSubscriptionDisableAndNonBlockingFaultIsolationController(t *testing.T) {
	r := setupSubscriptionControllerTest(t)
	r.GET("/api/touch", GetTouch)
	r.PUT("/api/outboundConnections", PutOutboundConnections)

	setting := configure.GetSettingNotNil()
	setting.ProxyModeWhenSubscribe = configure.ProxyModeDirect
	if err := configure.SetSetting(setting); err != nil {
		t.Fatal(err)
	}

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(slowStarted)
		<-releaseSlow
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprint(w, "upstream down")
	}))
	defer slowSrv.Close()

	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := "socks5://192.0.2.50:1080#Fast-Updated\ninvalid-node-line"
		_, _ = fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(body)))
	}))
	defer fastSrv.Close()

	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{
		{
			Address: slowSrv.URL,
			Remarks: "SlowSub",
			Servers: []configure.ServerRaw{{ServerObj: &serverObj.SOCKS{Server: "192.0.2.1", Port: 1080, Protocol: "socks5", Name: "Slow-Old"}}},
		},
		{
			Address: fastSrv.URL,
			Remarks: "FastSub",
			Servers: []configure.ServerRaw{{ServerObj: &serverObj.SOCKS{Server: "192.0.2.2", Port: 1080, Protocol: "socks5", Name: "Fast-Old"}}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 0, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.SubscriptionServerType, ID: 1, Sub: 1, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}

	// Start slow update on sub #1 in background; it must NOT hold the global
	// mutation lock during its remote HTTP fetch.
	slowDone := make(chan map[string]any, 1)
	go func() {
		_, resp := doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
			"_type": "subscription",
			"id":    1,
		})
		slowDone <- resp
	}()

	select {
	case <-slowStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for slow subscription fetch to start")
	}

	// While sub #1 is stuck fetching, sub #2 updates immediately with partial node skip!
	_, fastResp := doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
		"_type": "subscription",
		"id":    2,
	})
	if fastResp["code"] != "SUCCESS" {
		t.Fatalf("fast subscription update blocked or failed while slow subscription was fetching: %+v", fastResp)
	}
	fetchMeta := fastResp["data"].(map[string]any)["fetchMeta"].(map[string]any)
	if int(fetchMeta["nodeCount"].(float64)) != 1 || int(fetchMeta["skippedNodes"].(float64)) != 1 {
		t.Fatalf("unexpected fetchMeta for fast subscription: %+v", fetchMeta)
	}

	// Now unblock slowSrv (returns 502): sub #1 fails cleanly without affecting sub #2.
	close(releaseSlow)
	slowResp := <-slowDone
	if slowResp["code"] != "FAIL" {
		t.Fatalf("expected slow subscription 502 to fail, got %+v", slowResp)
	}
	if got := configure.GetSubscription(0).Servers[0].ServerObj.GetName(); got != "Slow-Old" {
		t.Fatalf("expected failed sub #1 to keep existing server, got %q", got)
	}
	if got := configure.GetSubscription(1).Servers[0].ServerObj.GetName(); got != "Fast-Updated" {
		t.Fatalf("expected sub #2 updated server intact, got %q", got)
	}

	// Disable sub #1 via PATCH /api/subscription -> removes only sub #1 from proxy group.
	_, patchResp := doJSONReq(t, r, http.MethodPatch, "/api/subscription", map[string]any{
		"subscription": map[string]any{
			"_type":    "subscription",
			"id":       1,
			"address":  slowSrv.URL,
			"remarks":  "SlowSub",
			"disabled": true,
		},
	})
	if patchResp["code"] != "SUCCESS" {
		t.Fatalf("PATCH disable failed: %+v", patchResp)
	}
	if got := configure.GetConnectedServersByOutbound("proxy").Get(); len(got) != 1 || got[0].Sub != 1 {
		t.Fatalf("expected only sub #2 remaining connected, got %+v", got)
	}

	// PUT /api/subscription on disabled sub #1 must fail with SUBSCRIPTION_DISABLED.
	_, disabledUpdResp := doJSONReq(t, r, http.MethodPut, "/api/subscription", map[string]any{
		"_type": "subscription",
		"id":    1,
	})
	if disabledUpdResp["code"] != "FAIL" || disabledUpdResp["errorCode"] != "SUBSCRIPTION_DISABLED" {
		t.Fatalf("expected SUBSCRIPTION_DISABLED, got %+v", disabledUpdResp)
	}
}
