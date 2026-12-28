package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
)

func invokePutDnsRules(body string) (*httptest.ResponseRecorder, common.Code) {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPut, "/dnsRules", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	PutDnsRules(ctx)
	var resp struct {
		Code common.Code `json:"code"`
	}
	_ = json.Unmarshal(recorder.Body.Bytes(), &resp)
	return recorder, resp.Code
}

func TestPutDnsRulesMultiUpstreamOrderingAndValidation(t *testing.T) {
	previous := configure.GetDnsRulesNotNil()
	t.Cleanup(func() { _ = configure.SetDnsRules(previous) })

	// Valid ordered multi-DoH rule persists exact order and defaults policy to fallback.
	rec, code := invokePutDnsRules(`[
		{
			"server": "https://dns.alidns.com/dns-query",
			"upstreams": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
			"domains": "geosite:cn",
			"outbound": "direct"
		},
		{
			"server": "https://cloudflare-dns.com/dns-query",
			"upstreams": ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"],
			"domains": "",
			"outbound": "proxy",
			"policy": "parallel"
		}
	]`)
	if code != common.SUCCESS {
		t.Fatalf("valid multi-upstream PutDnsRules failed: %s", rec.Body.String())
	}

	stored := configure.GetDnsRulesNotNil()
	if len(stored) != 2 {
		t.Fatalf("expected 2 stored rules, got %d", len(stored))
	}
	if !reflect.DeepEqual(stored[0].Upstreams, []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"}) || stored[0].Policy != "fallback" {
		t.Fatalf("stored[0] = %+v", stored[0])
	}
	if !reflect.DeepEqual(stored[1].Upstreams, []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"}) || stored[1].Policy != "parallel" {
		t.Fatalf("stored[1] = %+v", stored[1])
	}

	// Reject unsupported backup upstream (e.g. quic://).
	if _, code := invokePutDnsRules(`[{"upstreams":["https://dns.google/dns-query","quic://dns.adguard.com"],"outbound":"proxy"}]`); code == common.SUCCESS {
		t.Fatal("expected quic:// backup upstream to be rejected")
	}

	// Reject invalid policy.
	if _, code := invokePutDnsRules(`[{"upstreams":["https://dns.google/dns-query","https://cloudflare-dns.com/dns-query"],"policy":"random","outbound":"proxy"}]`); code == common.SUCCESS {
		t.Fatal("expected unknown DNS policy to be rejected")
	}

	// Reject > MaxDnsUpstreamsPerRule upstreams in one rule.
	if _, code := invokePutDnsRules(`[{"upstreams":["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","223.5.5.5"],"outbound":"direct"}]`); code == common.SUCCESS {
		t.Fatal("expected > 5 upstreams per rule to be rejected")
	}

	// Single-item upstreams array without legacy server/upstream fields must preserve ordered[0].
	rec, code = invokePutDnsRules(`[{"upstreams":["localhost"],"domains":"geosite:private","outbound":"direct"}]`)
	if code != common.SUCCESS {
		t.Fatalf("single-item upstreams PutDnsRules failed: %s", rec.Body.String())
	}
	stored = configure.GetDnsRulesNotNil()
	if len(stored) != 1 || stored[0].Server != "localhost" || stored[0].Upstream != "localhost" {
		t.Fatalf("single-item upstreams lost server value: %+v", stored)
	}
}
