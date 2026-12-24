package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/server/service"
)

func TestGetEgressController(t *testing.T) {
	orig := getEgressFunc
	t.Cleanup(func() { getEgressFunc = orig })

	var gotOpts service.EgressOptions
	getEgressFunc = func(_ context.Context, opts service.EgressOptions) (service.EgressResult, error) {
		gotOpts = opts
		return service.EgressResult{
			Direct: service.EgressGroupResult{
				IPv4: &service.EgressEndpoint{IP: "223.104.68.142", CountryCode: "CN"},
			},
			Proxy: service.ProxyEgressResult{
				Running:           true,
				ActiveOutbound:    "PROXY-JP",
				EffectiveOutbound: "PROXY-JP",
				Group:             "PROXY-JP",
				IPv4:              &service.EgressEndpoint{IP: "45.76.211.88", CountryCode: "JP"},
				IPv6:              &service.EgressEndpoint{IP: "2400:6180:0:d0::19b:d001", CountryCode: "JP"},
			},
			CheckedAt: 1700000000000,
		}, nil
	}

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/egress?outbound=PROXY-JP&refresh=1", nil)
	GetEgress(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if gotOpts.Outbound != "PROXY-JP" || !gotOpts.Refresh {
		t.Fatalf("unexpected opts: %+v", gotOpts)
	}

	var resp struct {
		Code common.Code          `json:"code"`
		Data service.EgressResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Code != common.SUCCESS {
		t.Fatalf("code = %q, want SUCCESS", resp.Code)
	}
	if resp.Data.Direct.IPv4 == nil || resp.Data.Direct.IPv4.IP != "223.104.68.142" || resp.Data.Direct.IPv6 != nil {
		t.Fatalf("unexpected direct data: %+v", resp.Data.Direct)
	}
	if !resp.Data.Proxy.Running || resp.Data.Proxy.Group != "PROXY-JP" || resp.Data.Proxy.IPv6 == nil {
		t.Fatalf("unexpected proxy data: %+v", resp.Data.Proxy)
	}
}
