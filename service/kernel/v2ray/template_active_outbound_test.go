package v2ray

import (
	"slices"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func setupActiveOutboundTest(t *testing.T, groups []string, active string) {
	t.Helper()
	prevRoutingA := configure.GetRoutingA()
	prevInbounds := configure.GetCustomInbounds()
	prevActiveRaw := configure.GetActiveOutboundRaw()
	prevOutbounds := configure.GetOutbounds()

	for _, g := range groups {
		if g != configure.DefaultOutboundName {
			if err := configure.AddOutbound(g); err != nil {
				t.Fatalf("AddOutbound(%q): %v", g, err)
			}
		}
	}
	if active != "" {
		if err := configure.SetActiveOutbound(active); err != nil {
			t.Fatalf("SetActiveOutbound(%q): %v", active, err)
		}
	} else {
		_ = configure.ResetActiveOutbound()
	}

	t.Cleanup(func() {
		_ = configure.SetRoutingA(&prevRoutingA)
		_ = configure.SetCustomInbounds(prevInbounds)
		for _, g := range configure.GetOutbounds() {
			if g != configure.DefaultOutboundName && !slices.Contains(prevOutbounds, g) {
				_ = configure.RemoveOutbound(g)
			}
		}
		if prevActiveRaw == "" {
			_ = configure.ResetActiveOutbound()
		} else {
			_ = configure.SetActiveOutbound(prevActiveRaw)
		}
	})
}

func ruleTarget(r coreObj.RoutingRule) string {
	if r.BalancerTag != "" {
		return r.BalancerTag
	}
	return r.OutboundTag
}

func hasInbound(tags []string, want string) bool {
	return slices.Contains(tags, want) || slices.Contains(tags, want+"_ipv4") || slices.Contains(tags, want+"_ipv6")
}

func TestActiveOutboundSingleNodeAndBalancerAllModes(t *testing.T) {
	t.Run("single-node hyphenated active group across whitelist, global transparent, and catch-all", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"PROXY-JP", "PROXY_US"}, "PROXY-JP")

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentProxy
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		infos := []serverInfo{
			socksInfo("proxy", "192.0.2.1"),
			socksInfo("PROXY-JP", "192.0.2.2"),
			socksInfo("PROXY_US", "192.0.2.3"),
		}
		tmpl, err := NewTemplate(infos, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		if tmpl.EffectiveOutbound != "PROXY-JP" {
			t.Fatalf("EffectiveOutbound = %q, want PROXY-JP", tmpl.EffectiveOutbound)
		}

		sawGoogle := false
		sawHKMO := false
		sawTransparent := false
		sawCatchAll := false
		for _, r := range tmpl.Routing.Rules {
			if slices.Contains(r.Domain, "geosite:google") {
				sawGoogle = true
				if r.OutboundTag != "PROXY-JP" || r.BalancerTag != "" {
					t.Fatalf("google rule target = (%q, %q), want OutboundTag=PROXY-JP", r.OutboundTag, r.BalancerTag)
				}
			}
			if slices.Contains(r.IP, "geoip:hk") {
				sawHKMO = true
				if r.OutboundTag != "PROXY-JP" {
					t.Fatalf("hk/mo rule target = %q, want PROXY-JP", ruleTarget(r))
				}
			}
			if hasInbound(r.InboundTag, "transparent") && len(r.Domain) == 0 && len(r.IP) == 0 && r.Port == "" {
				sawTransparent = true
				if r.OutboundTag != "PROXY-JP" {
					t.Fatalf("transparent global rule target = %q, want PROXY-JP", ruleTarget(r))
				}
			}
			if r.Port == "0-65535" {
				sawCatchAll = true
				if r.OutboundTag != "PROXY-JP" {
					t.Fatalf("catch-all rule target = %q, want PROXY-JP", ruleTarget(r))
				}
			}
		}
		if !sawGoogle || !sawHKMO || !sawTransparent || !sawCatchAll {
			t.Fatalf("missing expected rules: google=%v hkmo=%v transparent=%v catchAll=%v", sawGoogle, sawHKMO, sawTransparent, sawCatchAll)
		}
	})

	t.Run("multi-node active group converts rules to BalancerTag", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"PROXY-JP"}, "PROXY-JP")

		setting := configure.NewSetting()
		setting.RulePortMode = configure.GfwlistMode
		setting.Transparent = configure.TransparentClose
		setting.DnsMode = configure.DnsModeOff

		infos := []serverInfo{
			socksInfo("proxy", "192.0.2.1"),
			socksInfo("PROXY-JP", "192.0.2.2"),
			socksInfo("PROXY-JP", "192.0.2.3"),
		}
		tmpl, err := NewTemplate(infos, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		if tmpl.EffectiveOutbound != "PROXY-JP" {
			t.Fatalf("EffectiveOutbound = %q, want PROXY-JP", tmpl.EffectiveOutbound)
		}
		var sawCatchAllBalancer bool
		for _, r := range tmpl.Routing.Rules {
			if r.Port == "0-65535" {
				sawCatchAllBalancer = r.BalancerTag == "PROXY-JP" && r.OutboundTag == ""
			}
			if r.OutboundTag == "PROXY-JP" {
				t.Fatalf("multi-node active group rule was not converted to BalancerTag: %+v", r)
			}
		}
		if !sawCatchAllBalancer {
			t.Fatal("catch-all rule did not convert multi-node active group to BalancerTag=PROXY-JP")
		}
	})
}

func TestActiveOutboundRoutingAMappingAndConflictRejection(t *testing.T) {
	t.Run("default proxy and -> proxy follow active group while explicit -> PROXY_US stays intact, even when proxy group is empty", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"PROXY-JP", "PROXY_US"}, "PROXY-JP")

		rules := `
default: proxy
domain(geosite:openai) -> PROXY_US
domain(geosite:google) -> proxy
domain(geosite:cn) -> direct
`
		if err := configure.SetRoutingA(&rules); err != nil {
			t.Fatal(err)
		}

		setting := configure.NewSetting()
		setting.RulePortMode = configure.RoutingAMode
		setting.Transparent = configure.TransparentFollowRule
		setting.TransparentType = configure.TransparentSystemProxy
		setting.DnsMode = configure.DnsModeOff

		// Intentionally omit any server in "proxy" group!
		infos := []serverInfo{
			socksInfo("PROXY-JP", "192.0.2.10"),
			socksInfo("PROXY-JP", "192.0.2.11"),
			socksInfo("PROXY_US", "192.0.2.20"),
		}
		tmpl, err := NewTemplate(infos, setting)
		if err != nil {
			t.Fatalf("NewTemplate with empty proxy group and active PROXY-JP: %v", err)
		}
		defer tmpl.Close()

		sawOpenAI := false
		sawGoogle := false
		sawDefault := false
		for _, r := range tmpl.Routing.Rules {
			if slices.Contains(r.Domain, "geosite:openai") {
				sawOpenAI = true
				if r.OutboundTag != "PROXY_US" || r.BalancerTag != "" {
					t.Fatalf("explicit PROXY_US rule was hijacked: %+v", r)
				}
			}
			if slices.Contains(r.Domain, "geosite:google") {
				sawGoogle = true
				if r.BalancerTag != "PROXY-JP" || r.OutboundTag != "" {
					t.Fatalf("-> proxy rule did not resolve to BalancerTag=PROXY-JP: %+v", r)
				}
			}
			if len(r.Domain) == 0 && len(r.IP) == 0 && r.Port == "" && hasInbound(r.InboundTag, "transparent") {
				sawDefault = true
				if r.BalancerTag != "PROXY-JP" {
					t.Fatalf("default: proxy rule did not resolve to BalancerTag=PROXY-JP: %+v", r)
				}
			}
		}
		if !sawOpenAI || !sawGoogle || !sawDefault {
			t.Fatalf("missing rules: openai=%v google=%v default=%v", sawOpenAI, sawGoogle, sawDefault)
		}
	})

	t.Run("custom RoutingA outbound conflicting with existing group name is rejected", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"JP"}, "JP")

		rules := `
outbound: JP = socks(address: 127.0.0.1, port: 1080)
default: JP
`
		if err := configure.SetRoutingA(&rules); err != nil {
			t.Fatal(err)
		}
		setting := configure.NewSetting()
		setting.RulePortMode = configure.RoutingAMode
		setting.Transparent = configure.TransparentClose
		setting.DnsMode = configure.DnsModeOff

		infos := []serverInfo{
			socksInfo("JP", "192.0.2.10"),
			socksInfo("JP", "192.0.2.11"),
		}
		_, err := NewTemplate(infos, setting)
		if err == nil || !strings.Contains(err.Error(), "conflicts") {
			t.Fatalf("expected conflict error for outbound: JP, got %v", err)
		}
	})
}

func TestActiveOutboundEmptyGroupFallback(t *testing.T) {
	t.Run("falls back to proxy when active group has no connected servers", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"EMPTY_JP", "US"}, "EMPTY_JP")

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentClose
		setting.DnsMode = configure.DnsModeOff

		infos := []serverInfo{
			socksInfo("proxy", "192.0.2.1"),
			socksInfo("US", "192.0.2.2"),
		}
		tmpl, err := NewTemplate(infos, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		if tmpl.EffectiveOutbound != "proxy" {
			t.Fatalf("EffectiveOutbound = %q, want proxy", tmpl.EffectiveOutbound)
		}
	})

	t.Run("falls back to first available group when both active and proxy are empty", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"EMPTY_JP", "US"}, "EMPTY_JP")

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentClose
		setting.DnsMode = configure.DnsModeOff

		infos := []serverInfo{
			socksInfo("US", "192.0.2.2"),
		}
		tmpl, err := NewTemplate(infos, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		if tmpl.EffectiveOutbound != "US" {
			t.Fatalf("EffectiveOutbound = %q, want US", tmpl.EffectiveOutbound)
		}
	})
}

func TestCustomInboundRoutingAStaysIsolatedFromGlobalActiveOutbound(t *testing.T) {
	t.Run("routingA custom inbound appends fallback rule to its bound group", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"JP", "US"}, "JP")

		if err := configure.SetCustomInbounds([]configure.CustomInbound{{
			Tag:           "fixed",
			Port:          20188,
			Protocol:      "http",
			Outbound:      "US",
			OutboundType:  "routingA",
			RoutingARules: "domain(domain:example.com) -> direct",
		}}); err != nil {
			t.Fatal(err)
		}

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentClose
		setting.DnsMode = configure.DnsModeOff

		infos := []serverInfo{
			socksInfo("JP", "192.0.2.1"),
			socksInfo("US", "192.0.2.2"),
		}
		tmpl, err := NewTemplate(infos, setting)
		if err != nil {
			t.Fatalf("NewTemplate: %v", err)
		}
		defer tmpl.Close()

		sawDirect := false
		sawFallbackUS := false
		for _, r := range tmpl.Routing.Rules {
			if !slices.Contains(r.InboundTag, "fixed_ipv4") && !slices.Contains(r.InboundTag, "fixed") {
				continue
			}
			if slices.Contains(r.Domain, "domain:example.com") && r.OutboundTag == "direct" {
				sawDirect = true
			}
			if len(r.Domain) == 0 && len(r.IP) == 0 && r.Port == "" && r.OutboundTag == "US" {
				sawFallbackUS = true
			}
		}
		if !sawDirect || !sawFallbackUS {
			t.Fatalf("custom inbound rules incomplete: direct=%v fallbackUS=%v", sawDirect, sawFallbackUS)
		}
	})

	t.Run("custom inbound bound to empty group fails explicitly instead of leaking to active group", func(t *testing.T) {
		setupActiveOutboundTest(t, []string{"JP", "EMPTY_US"}, "JP")

		if err := configure.SetCustomInbounds([]configure.CustomInbound{{
			Tag:          "fixed",
			Port:         20189,
			Protocol:     "socks",
			Outbound:     "EMPTY_US",
			OutboundType: "direct",
		}}); err != nil {
			t.Fatal(err)
		}

		setting := configure.NewSetting()
		setting.RulePortMode = configure.WhitelistMode
		setting.Transparent = configure.TransparentClose
		setting.DnsMode = configure.DnsModeOff

		_, err := NewTemplate([]serverInfo{socksInfo("JP", "192.0.2.1")}, setting)
		if err == nil || !strings.Contains(err.Error(), "EMPTY_US") {
			t.Fatalf("expected error referencing empty bound outbound EMPTY_US, got %v", err)
		}
	})
}
