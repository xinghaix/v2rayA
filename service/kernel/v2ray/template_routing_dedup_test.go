package v2ray

import (
	"slices"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func setTestPorts(t *testing.T, p configure.Ports) {
	t.Helper()
	prev := *configure.GetPortsNotNil()
	if err := configure.SetPorts(&p); err != nil {
		t.Fatalf("SetPorts: %v", err)
	}
	t.Cleanup(func() {
		_ = configure.SetPorts(&prev)
	})
}

func countGeoRules(rules []coreObj.RoutingRule) int {
	n := 0
	for _, r := range rules {
		isGeo := false
		for _, d := range r.Domain {
			if strings.HasPrefix(d, "geosite:") || strings.HasPrefix(d, "ext:") {
				isGeo = true
				break
			}
		}
		if !isGeo {
			for _, ip := range r.IP {
				if strings.HasPrefix(ip, "geoip:") || strings.HasPrefix(ip, "ext:") {
					isGeo = true
					break
				}
			}
		}
		if isGeo {
			n++
		}
	}
	return n
}

func TestRoutingRulesDeduplicatedWhenTransparentMatchesRulePortMode(t *testing.T) {
	t.Run("whitelist rule-port + whitelist transparent emits one merged rule set", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"proxy"}, "proxy")
		setTestPorts(t, configure.Ports{
			Socks5:        20170,
			Http:          20171,
			Socks5WithPac: 20173,
			HttpWithPac:   20172,
		})

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentWhitelist
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		tmpl, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		if got := countGeoRules(tmpl.Routing.Rules); got != 5 {
			t.Fatalf("geo routing rules = %d, want 5 (deduplicated)", got)
		}

		for _, r := range tmpl.Routing.Rules {
			if strings.HasSuffix(r.RuleTag, "#2") {
				t.Fatalf("unexpected duplicate rule tag %q: %+v", r.RuleTag, r)
			}
			if strings.HasPrefix(r.RuleTag, "whitelist:") {
				if !hasInbound(r.InboundTag, "rule-http") || !hasInbound(r.InboundTag, "rule-socks") || !hasInbound(r.InboundTag, "transparent") {
					t.Fatalf("merged rule %q missing expected inbounds: %v", r.RuleTag, r.InboundTag)
				}
			}
		}
	})

	t.Run("gfwlist rule-port + gfwlist transparent emits one merged rule set", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"proxy"}, "proxy")
		setTestPorts(t, configure.Ports{
			Socks5:      20170,
			Http:        20171,
			HttpWithPac: 20172,
		})

		setting := configure.NewSetting()
		setting.RulePortMode = configure.GfwlistMode
		setting.Transparent = configure.TransparentGfwlist
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		tmpl, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		gfwDefaultCount := 0
		for _, r := range tmpl.Routing.Rules {
			if strings.HasSuffix(r.RuleTag, "#2") {
				t.Fatalf("unexpected duplicate rule tag %q: %+v", r.RuleTag, r)
			}
			if r.RuleTag == "gfwlist:default-direct" {
				gfwDefaultCount++
				if !hasInbound(r.InboundTag, "rule-http") || !hasInbound(r.InboundTag, "transparent") {
					t.Fatalf("gfwlist rule missing merged inbounds: %v", r.InboundTag)
				}
			}
		}
		if gfwDefaultCount != 1 {
			t.Fatalf("gfwlist:default-direct count = %d, want 1", gfwDefaultCount)
		}
	})

	t.Run("different rule-port and transparent modes stay separate", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"proxy"}, "proxy")
		setTestPorts(t, configure.Ports{
			Socks5:      20170,
			Http:        20171,
			HttpWithPac: 20172,
		})

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentGfwlist
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		tmpl, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		var sawWhitelistRuleHTTP, sawGfwTransparent bool
		for _, r := range tmpl.Routing.Rules {
			if r.RuleTag == "whitelist:cn-domain" {
				sawWhitelistRuleHTTP = hasInbound(r.InboundTag, "rule-http") && !hasInbound(r.InboundTag, "transparent")
			}
			if r.RuleTag == "gfwlist:default-direct" {
				sawGfwTransparent = hasInbound(r.InboundTag, "transparent") && !hasInbound(r.InboundTag, "rule-http")
			}
		}
		if !sawWhitelistRuleHTTP || !sawGfwTransparent {
			t.Fatalf("expected disjoint whitelist(rule-http) and gfwlist(transparent), got whitelist=%v gfwlist=%v", sawWhitelistRuleHTTP, sawGfwTransparent)
		}
	})

	t.Run("disabled rule ports omit dead whitelist geo rules", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"proxy"}, "proxy")
		setTestPorts(t, configure.Ports{
			Socks5:        20170,
			Http:          20171,
			Socks5WithPac: 0,
			HttpWithPac:   0,
			Vmess:         0,
		})

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentProxy
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		tmpl, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		if got := countGeoRules(tmpl.Routing.Rules); got != 0 {
			t.Fatalf("disabled rule ports emitted %d dead geo rules, want 0", got)
		}
	})

	t.Run("disabled rule ports with transparent follow-rule RoutingA still route transparent", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"proxy"}, "proxy")
		setTestPorts(t, configure.Ports{
			Socks5:        20170,
			Http:          20171,
			Socks5WithPac: 0,
			HttpWithPac:   0,
			Vmess:         0,
		})
		rules := "default: proxy\ndomain(geosite:cn) -> direct\n"
		if err := configure.SetRoutingA(&rules); err != nil {
			t.Fatal(err)
		}

		setting := configure.NewSetting()
		setting.RulePortMode = configure.RoutingAMode
		setting.Transparent = configure.TransparentFollowRule
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		tmpl, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		sawCN := false
		for _, r := range tmpl.Routing.Rules {
			if slices.Contains(r.Domain, "geosite:cn") {
				sawCN = true
				if !hasInbound(r.InboundTag, "transparent") {
					t.Fatalf("RoutingA rule missing transparent inbound: %v", r.InboundTag)
				}
				if hasInbound(r.InboundTag, "rule-http") || hasInbound(r.InboundTag, "rule-socks") {
					t.Fatalf("RoutingA rule retained disabled rule-port inbound: %v", r.InboundTag)
				}
			}
		}
		if !sawCN {
			t.Fatal("expected geosite:cn RoutingA rule for transparent inbound")
		}
	})
}
