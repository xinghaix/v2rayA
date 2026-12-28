package v2ray

import (
	"encoding/json"
	"testing"

	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func TestBuildReqMetaUniqueRuleTagsAndMetadata(t *testing.T) {
	tmpl := &Template{
		EffectiveOutbound: "PROXY-JP",
		Outbounds: []coreObj.OutboundObject{
			{
				Tag:      "『JP-Tokyo-01』",
				Protocol: "vless",
				Balancers: []string{
					"PROXY-JP",
				},
				ProxySettings: &coreObj.ProxySettings{Tag: "relay-hk"},
			},
			{
				Tag:      "relay-hk",
				Protocol: "shadowsocks",
			},
			{
				Tag:      "DEAD-GROUP",
				Protocol: "blackhole",
			},
			{
				Tag:      "direct",
				Protocol: "freedom",
			},
		},
		DnsModuleConfig: json.RawMessage(`{
			"rules": [
				{"id": "dns-cn", "domain_suffix": ["cn", "qq.com"], "action": "route"}
			]
		}`),
	}
	tmpl.Routing.Balancers = []coreObj.Balancer{
		{
			Tag:         "PROXY-JP",
			Selector:    []string{"『JP-Tokyo-01』"},
			FallbackTag: "『JP-Tokyo-01』",
			Strategy:    coreObj.BalancerStrategy{Type: "leastPing"},
		},
	}
	tmpl.Routing.Rules = []coreObj.RoutingRule{
		{Type: "field", InboundTag: []string{"api-in"}, OutboundTag: "api-out"},
		{Type: "field", RuleTag: "whitelist:geolocation-!cn", BalancerTag: "PROXY-JP", Domain: []string{"geosite:geolocation-!cn"}},
		{Type: "field", RuleTag: "whitelist:geolocation-!cn", BalancerTag: "PROXY-JP", Domain: []string{"geosite:geolocation-!cn"}},
		{Type: "field", RuleTag: "server-whitelist", OutboundTag: "direct", Domain: []string{"node1.example.com"}},
		{Type: "field", RuleTag: "server-whitelist", OutboundTag: "direct", IP: []string{"1.2.3.4"}},
		{Type: "field", RuleTag: "routingA:1", OutboundTag: "direct", Domain: []string{"suffix:example.com"}},
		{Type: "field", RuleTag: "default:catch-all", BalancerTag: "PROXY-JP", Port: "0-65535"},
	}

	tmpl.buildReqMeta()

	if tmpl.ReqMeta == nil {
		t.Fatalf("expected ReqMeta to be populated")
	}

	// Verify all non-api rules have unique non-empty RuleTags.
	seen := make(map[string]bool)
	for _, r := range tmpl.Routing.Rules {
		if r.OutboundTag == "api-out" {
			if r.RuleTag != "" {
				t.Fatalf("api-out rule should not get a RuleTag, got %q", r.RuleTag)
			}
			continue
		}
		if r.RuleTag == "" {
			t.Fatalf("non-api rule missing RuleTag: %+v", r)
		}
		if seen[r.RuleTag] {
			t.Fatalf("duplicate RuleTag generated: %q", r.RuleTag)
		}
		seen[r.RuleTag] = true
		if _, ok := tmpl.ReqMeta.Rules[r.RuleTag]; !ok {
			t.Fatalf("RuleTag %q missing from ReqMeta.Rules", r.RuleTag)
		}
	}

	if got := tmpl.ReqMeta.Rules["whitelist:geolocation-!cn"]; got.TargetGroup != "PROXY-JP" || got.Strategy != "leastPing" || got.RuleDesc != "geosite:geolocation-!cn" {
		t.Fatalf("unexpected whitelist rule meta: %+v", got)
	}
	if _, ok := tmpl.ReqMeta.Rules["whitelist:geolocation-!cn#2"]; !ok {
		t.Fatalf("expected deduplicated #2 rule tag in ReqMeta.Rules: %+v", tmpl.ReqMeta.Rules)
	}
	if got := tmpl.ReqMeta.Rules["routingA:1"]; got.RuleDesc != "routingA: domain(suffix:example.com)" {
		t.Fatalf("unexpected routingA rule desc: %+v", got)
	}

	ob := tmpl.ReqMeta.Outbounds["『JP-Tokyo-01』"]
	if ob.NodeName != "JP-Tokyo-01" || ob.Protocol != "vless" || len(ob.StaticDeps) != 1 || ob.StaticDeps[0] != "relay-hk" {
		t.Fatalf("unexpected outbound meta: %+v", ob)
	}
	dead := tmpl.ReqMeta.Outbounds["DEAD-GROUP"]
	if !dead.Isolated {
		t.Fatalf("expected DEAD-GROUP blackhole to be marked Isolated")
	}
	if got := tmpl.ReqMeta.DNSRules["dns-cn"]; got != "dns: suffix(cn, qq.com)" {
		t.Fatalf("unexpected DNS rule desc: %q", got)
	}
}
