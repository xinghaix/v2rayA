package service

import (
	"context"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func TestEnrichRequestRecordFiveStageChainAndEdgeCases(t *testing.T) {
	meta := &v2ray.ReqMeta{
		ActiveOutbound:    "PROXY-EMPTY",
		EffectiveOutbound: "PROXY-JP",
		ActiveFallback:    "active group PROXY-EMPTY is empty -> fallback to PROXY-JP",
		Rules: map[string]v2ray.ReqRuleMeta{
			"whitelist:geolocation-!cn": {
				RuleTag:           "whitelist:geolocation-!cn",
				RuleDesc:          "geosite:geolocation-!cn",
				TargetGroup:       "PROXY-JP",
				Strategy:          "leastPing",
				UsesActiveDefault: true,
			},
			"routingA:1": {
				RuleTag:     "routingA:1",
				RuleDesc:    "routingA: domain(suffix:dead.invalid)",
				TargetGroup: "DEAD-GROUP",
				Strategy:    "single",
			},
		},
		Outbounds: map[string]v2ray.ReqOutboundMeta{
			"『JP-Tokyo-01』": {
				Tag:        "『JP-Tokyo-01』",
				NodeName:   "JP-Tokyo-01",
				Protocol:   "vless",
				GroupName:  "PROXY-JP",
				StaticDeps: []string{"relay-hk"},
			},
			"relay-hk": {
				Tag:      "relay-hk",
				NodeName: "HK-Relay-IEPL",
				Protocol: "shadowsocks",
			},
			"DEAD-GROUP": {
				Tag:      "DEAD-GROUP",
				NodeName: "DEAD-GROUP",
				Protocol: "blackhole",
				Isolated: true,
			},
		},
		DNSRules: map[string]string{
			"dns-foreign": "dns: domain(geosite:geolocation-!cn)",
		},
	}

	// 1. Proxied TLS request with empty active-group fallback + static relay inference.
	ttfb := 38.4
	rec := EnrichRequestRecord(v2ray.RequestRecord{
		ID:          1,
		Kind:        "tls",
		Network:     "TCP",
		Protocol:    "TLS",
		Host:        "api.github.com",
		Port:        443,
		Status:      "closed",
		TTFBMs:      &ttfb,
		InboundTag:  "rule-http_ipv4",
		RuleTag:     "whitelist:geolocation-!cn",
		OutboundTag: "『JP-Tokyo-01』",
		Chain:       []v2ray.RequestChainHop{{Tag: "『JP-Tokyo-01』", Proto: "vless", Role: "outbound"}},
	}, meta)

	if rec.InboundTag != "rule-http" {
		t.Fatalf("expected dual-stack suffix stripped, got %q", rec.InboundTag)
	}
	if rec.RuleDesc != "geosite:geolocation-!cn" || rec.Group != "PROXY-JP" || rec.Strategy != "leastPing" {
		t.Fatalf("unexpected rule/group enrichment: %+v", rec)
	}
	if rec.EffectiveNode != "JP-Tokyo-01" || rec.EffectiveProto != "vless" {
		t.Fatalf("unexpected effective node: %+v", rec)
	}
	if !strings.Contains(rec.FallbackNote, "PROXY-EMPTY") {
		t.Fatalf("expected empty-active-group fallback note, got %q", rec.FallbackNote)
	}
	if len(rec.Chain) != 2 || !rec.Chain[0].Inferred || rec.Chain[0].Label != "HK-Relay-IEPL" || rec.Chain[1].Label != "JP-Tokyo-01" {
		t.Fatalf("expected static relay prepended before landing node, got %+v", rec.Chain)
	}

	// 2. Isolated dead group blackhole annotation.
	dead := EnrichRequestRecord(v2ray.RequestRecord{
		ID:          2,
		Kind:        "tls",
		Host:        "dead.invalid",
		Port:        443,
		Status:      "blocked",
		RuleTag:     "routingA:1",
		OutboundTag: "DEAD-GROUP",
		Chain:       []v2ray.RequestChainHop{{Tag: "DEAD-GROUP", Proto: "blackhole", Role: "block"}},
	}, meta)
	if !strings.Contains(dead.FallbackNote, "isolated via blackhole") {
		t.Fatalf("expected isolated blackhole fallback note, got %q", dead.FallbackNote)
	}

	// 3. DNS query trace with failover skipped upstream and proxied upstream.
	dnsRec := EnrichRequestRecord(v2ray.RequestRecord{
		ID:           3,
		Kind:         "dns",
		Protocol:     "DNS",
		Method:       "A",
		Host:         "openai.com",
		Port:         53,
		Status:       "closed",
		DNSRCode:     "NOERROR",
		RuleTag:      "dns-foreign",
		OutboundTag:  "『JP-Tokyo-01』",
		FallbackNote: "failover skipped: 8.8.8.8:53",
		Chain: []v2ray.RequestChainHop{
			{Tag: "8.8.8.8:53", Proto: "DNS", Role: "skipped"},
			{Tag: "https://1.1.1.1/dns-query", Proto: "DoH", Role: "upstream"},
			{Tag: "『JP-Tokyo-01』", Role: "outbound"},
		},
	}, meta)
	if dnsRec.Group != "DNS" || dnsRec.RuleDesc != "dns: domain(geosite:geolocation-!cn)" {
		t.Fatalf("unexpected DNS enrichment: %+v", dnsRec)
	}
	if dnsRec.EffectiveNode != "https://1.1.1.1/dns-query" || dnsRec.EffectiveProto != "DoH" {
		t.Fatalf("unexpected DNS effective node: %+v", dnsRec)
	}
	if dnsRec.Chain[2].Label != "JP-Tokyo-01" {
		t.Fatalf("expected DNS outbound hop label mapped to node name, got %+v", dnsRec.Chain[2])
	}

	// 4. TUN forced direct exclusion.
	forced := EnrichRequestRecord(v2ray.RequestRecord{
		ID:          4,
		Kind:        "tcp",
		Host:        "10.0.0.2",
		Port:        22,
		RuleTag:     "forced:exclude",
		OutboundTag: "direct",
	}, meta)
	if forced.Group != "direct" || forced.EffectiveNode != "direct" || !strings.Contains(forced.RuleDesc, "forced:exclude") {
		t.Fatalf("unexpected forced exclude enrichment: %+v", forced)
	}
}

func TestUpdateAndCloseRequestsValidation(t *testing.T) {
	badCap := 10
	if _, err := UpdateRequestsConfig(context.Background(), v2ray.RequestConfigPatch{Capacity: &badCap}); err == nil {
		t.Fatalf("expected BAD_REQUEST for capacity < 100")
	}
	badCapHi := 99999
	if _, err := UpdateRequestsConfig(context.Background(), v2ray.RequestConfigPatch{Capacity: &badCapHi}); err == nil {
		t.Fatalf("expected BAD_REQUEST for capacity > 5000")
	}
	badIdle := -5
	if _, err := UpdateRequestsConfig(context.Background(), v2ray.RequestConfigPatch{IdleTimeoutSec: &badIdle}); err == nil {
		t.Fatalf("expected BAD_REQUEST for negative idleTimeoutSec")
	}
	if _, err := CloseRequests(context.Background(), v2ray.RequestCloseRequest{}); err == nil {
		t.Fatalf("expected BAD_REQUEST when neither id nor all is set")
	}
}
