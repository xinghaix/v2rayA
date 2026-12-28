package iptables

import (
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
)

func withMockLanClients(t *testing.T, cfg configure.TproxyLanClients) {
	t.Helper()
	prev := getTproxyLanClients
	getTproxyLanClients = func() configure.TproxyLanClients { return cfg }
	t.Cleanup(func() { getTproxyLanClients = prev })
}

func sampleLanClientEntries() []configure.LanClientEntry {
	return []configure.LanClientEntry{
		{Value: "A4:83:E7:2B:91:04", Type: configure.LanClientTypeMAC, Note: "MacBook", Enabled: true},
		{Value: "192.168.2.10", Type: configure.LanClientTypeIPv4, Note: "Desktop", Enabled: true},
		{Value: "192.168.2.128/25", Type: configure.LanClientTypeCIDR, Note: "Lab", Enabled: true},
		{Value: "2408:824e:148:1e00::10", Type: configure.LanClientTypeIPv6, Note: "Desktop v6", Enabled: true},
		{Value: "192.168.2.99", Type: configure.LanClientTypeIPv4, Note: "Disabled", Enabled: false},
	}
}

func TestLanClientsAllModeLeavesRulesUnchanged(t *testing.T) {
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:    configure.LanClientFilterAll,
		Entries: sampleLanClientEntries(),
	})

	for name, out := range map[string]string{
		"legacy tproxy":   legacyTproxyRules(t, true),
		"legacy redirect": legacyRedirectRules(t, true),
		"nft tproxy":      nftTproxyTable(t, true),
		"nft redirect":    nftRedirectTable(t, true),
	} {
		for _, forbidden := range []string{"TP_PRE_GATE", "DNS_MARK_PRE_GATE", "DNS_REDIRECT_PRE_GATE", "tp_pre_gate", "lan_clients_"} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("%s in mode=all unexpectedly contains %q:\n%s", name, forbidden, out)
			}
		}
	}
}

func boolPtr(v bool) *bool { return &v }

func TestLegacyTproxyLanClientsAllowMode(t *testing.T) {
	// Default allow mode: proxyLocal=false (isolates host OUTPUT & loopback).
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:    configure.LanClientFilterAllow,
		Entries: sampleLanClientEntries(),
	})

	rules := legacyTproxyRules(t, true)
	for _, want := range []string{
		"iptables -w 2 -t mangle -N TP_PRE_GATE",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -i lo -j RETURN",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -m addrtype --src-type LOCAL -j RETURN",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -g TP_PRE",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -s 192.168.2.10 -g TP_PRE",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -s 192.168.2.128/25 -g TP_PRE",
		"iptables -w 2 -t mangle -I PREROUTING -j TP_PRE_GATE",
		"iptables -w 2 -t mangle -I PREROUTING -p udp --dport 53 -j DNS_MARK_PRE_GATE",
		"ip6tables -w 2 -t mangle -A TP_PRE_GATE -i lo -j RETURN",
		"ip6tables -w 2 -t mangle -A TP_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -g TP_PRE",
		"ip6tables -w 2 -t mangle -A TP_PRE_GATE -s 2408:824e:148:1e00::10 -g TP_PRE",
		"ip6tables -w 2 -t mangle -I PREROUTING -j TP_PRE_GATE",
		"ip6tables -w 2 -t mangle -I PREROUTING -p tcp --dport 53 -j DNS_MARK_PRE_GATE",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in legacy tproxy allow (proxyLocal=false) rules:\n%s", want, rules)
		}
	}
	// Disabled entry, IPv6 in iptables, IPv4 in ip6tables, catch-all -g, and all OUTPUT hooks must be absent.
	for _, forbidden := range []string{
		"192.168.2.99",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -s 2408:",
		"ip6tables -w 2 -t mangle -A TP_PRE_GATE -s 192.168.2.10",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -g TP_PRE",
		"TP_OUT",
		"iptables -w 2 -t mangle -I OUTPUT",
		"ip6tables -w 2 -t mangle -I OUTPUT",
		"-A TP_PRE_GATE -i lo -g TP_PRE",
	} {
		if strings.Contains(rules, forbidden) {
			t.Fatalf("unexpected %q in legacy tproxy allow (proxyLocal=false) rules:\n%s", forbidden, rules)
		}
	}
	if strings.Index(rules, "iptables -w 2 -t mangle -N TP_PRE_GATE") > strings.Index(rules, "iptables -w 2 -t mangle -I PREROUTING -j TP_PRE_GATE") {
		t.Fatalf("TP_PRE_GATE must be created before PREROUTING hook")
	}

	// Explicit proxyLocal=true keeps OUTPUT hooks and local/lo passthrough.
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:       configure.LanClientFilterAllow,
		ProxyLocal: boolPtr(true),
		Entries:    sampleLanClientEntries(),
	})
	rulesLocal := legacyTproxyRules(t, true)
	for _, want := range []string{
		"iptables -w 2 -t mangle -A TP_PRE_GATE -i lo -g TP_PRE",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -m addrtype --src-type LOCAL -g TP_PRE",
		"iptables -w 2 -t mangle -I OUTPUT -j TP_OUT",
		"iptables -w 2 -t mangle -I OUTPUT -p udp --dport 53 -j DNS_MARK",
		"ip6tables -w 2 -t mangle -I OUTPUT -j TP_OUT",
		"ip6tables -w 2 -t mangle -I OUTPUT -p tcp --dport 53 -j DNS_MARK",
	} {
		if !strings.Contains(rulesLocal, want) {
			t.Fatalf("missing %q in legacy tproxy allow (proxyLocal=true) rules:\n%s", want, rulesLocal)
		}
	}
}

func TestLegacyTproxyAndRedirectLanClientsDenyMode(t *testing.T) {
	// Default deny mode keeps proxyLocal=true.
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:    configure.LanClientFilterDeny,
		Entries: sampleLanClientEntries(),
	})

	tproxy := legacyTproxyRules(t, true)
	for _, want := range []string{
		"iptables -w 2 -t mangle -A TP_PRE_GATE -i lo -g TP_PRE",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -j RETURN",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -s 192.168.2.10 -j RETURN",
		"iptables -w 2 -t mangle -A TP_PRE_GATE -g TP_PRE",
		"iptables -w 2 -t mangle -I OUTPUT -j TP_OUT",
		"iptables -w 2 -t mangle -A DNS_MARK_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -j RETURN",
		"iptables -w 2 -t mangle -A DNS_MARK_PRE_GATE -g DNS_MARK",
		"ip6tables -w 2 -t mangle -A TP_PRE_GATE -s 2408:824e:148:1e00::10 -j RETURN",
		"ip6tables -w 2 -t mangle -A TP_PRE_GATE -g TP_PRE",
	} {
		if !strings.Contains(tproxy, want) {
			t.Fatalf("missing %q in legacy tproxy deny rules:\n%s", want, tproxy)
		}
	}

	redirect := legacyRedirectRules(t, true)
	for _, want := range []string{
		"iptables -w 2 -t nat -A TP_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -j RETURN",
		"iptables -w 2 -t nat -A TP_PRE_GATE -g TP_PRE",
		"iptables -w 2 -t nat -I PREROUTING -p tcp -j TP_PRE_GATE",
		"iptables -w 2 -t nat -I OUTPUT -p tcp -j TP_OUT",
		"iptables -w 2 -t nat -I PREROUTING -p udp --dport 53 -j DNS_REDIRECT_PRE_GATE",
		"iptables -w 2 -t nat -I OUTPUT -p udp --dport 53 -j DNS_REDIRECT",
	} {
		if !strings.Contains(redirect, want) {
			t.Fatalf("missing %q in legacy redirect deny rules:\n%s", want, redirect)
		}
	}

	// Explicit proxyLocal=false in deny mode must RETURN lo/LOCAL before catch-all -g and omit OUTPUT hooks.
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:       configure.LanClientFilterDeny,
		ProxyLocal: boolPtr(false),
		Entries:    sampleLanClientEntries(),
	})
	redirectNoLocal := legacyRedirectRules(t, true)
	for _, want := range []string{
		"iptables -w 2 -t nat -A TP_PRE_GATE -i lo -j RETURN",
		"iptables -w 2 -t nat -A TP_PRE_GATE -m addrtype --src-type LOCAL -j RETURN",
		"iptables -w 2 -t nat -A TP_PRE_GATE -g TP_PRE",
		"iptables -w 2 -t nat -I PREROUTING -p udp --dport 53 -j DNS_REDIRECT_PRE_GATE",
	} {
		if !strings.Contains(redirectNoLocal, want) {
			t.Fatalf("missing %q in legacy redirect deny (proxyLocal=false) rules:\n%s", want, redirectNoLocal)
		}
	}
	for _, forbidden := range []string{"TP_OUT", "iptables -w 2 -t nat -I OUTPUT", "ip6tables -w 2 -t nat -I OUTPUT"} {
		if strings.Contains(redirectNoLocal, forbidden) {
			t.Fatalf("unexpected %q in legacy redirect deny (proxyLocal=false) rules:\n%s", forbidden, redirectNoLocal)
		}
	}
}

func TestNftTproxyAndRedirectLanClientsAllowAndDeny(t *testing.T) {
	// Default allow mode: proxyLocal=false omits chain tp_out and chain output, and RETURNs lo/local.
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:    configure.LanClientFilterAllow,
		Entries: sampleLanClientEntries(),
	})

	tproxy := nftTproxyTable(t, true)
	for _, want := range []string{
		"set lan_clients_mac",
		"a4:83:e7:2b:91:04",
		"set lan_clients_v4",
		"192.168.2.10",
		"192.168.2.128/25",
		"chain tp_pre_gate {",
		`iifname "lo" return`,
		"fib saddr type local return",
		"ether saddr @lan_clients_mac goto tp_pre",
		"ip saddr @lan_clients_v4 goto tp_pre",
		"chain dns_mark_pre_gate {",
		"jump dns_mark_pre_gate",
		"jump tp_pre_gate",
	} {
		if !strings.Contains(tproxy, want) {
			t.Fatalf("missing %q in nft tproxy allow (proxyLocal=false) table:\n%s", want, tproxy)
		}
	}
	for _, forbidden := range []string{"192.168.2.99", "chain tp_out {", "chain output {", `iifname "lo" goto`} {
		if strings.Contains(tproxy, forbidden) {
			t.Fatalf("unexpected %q in nft tproxy allow (proxyLocal=false) table:\n%s", forbidden, tproxy)
		}
	}

	// Explicit proxyLocal=true in allow mode restores output/tp_out and lo/local goto.
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:       configure.LanClientFilterAllow,
		ProxyLocal: boolPtr(true),
		Entries:    sampleLanClientEntries(),
	})
	tproxyLocal := nftTproxyTable(t, true)
	for _, want := range []string{"chain tp_out {", "chain output {", `iifname "lo" goto tp_pre`, "fib saddr type local goto tp_pre"} {
		if !strings.Contains(tproxyLocal, want) {
			t.Fatalf("missing %q in nft tproxy allow (proxyLocal=true) table:\n%s", want, tproxyLocal)
		}
	}

	// Empty allowlist must not emit empty sets (invalid nft syntax).
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:    configure.LanClientFilterAllow,
		Entries: []configure.LanClientEntry{{Value: "192.168.2.99", Type: configure.LanClientTypeIPv4, Enabled: false}},
	})
	emptyAllow := nftTproxyTable(t, true)
	if strings.Contains(emptyAllow, "set lan_clients_") {
		t.Fatalf("empty allowlist must not declare empty nft sets:\n%s", emptyAllow)
	}
	if !strings.Contains(emptyAllow, "chain tp_pre_gate {") {
		t.Fatalf("empty allowlist must still install tp_pre_gate to bypass LAN clients:\n%s", emptyAllow)
	}

	// Deny mode in nftRedirect (default proxyLocal=true keeps tp_out).
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:    configure.LanClientFilterDeny,
		Entries: sampleLanClientEntries(),
	})
	redir := nftRedirectTable(t, true)
	for _, want := range []string{
		"chain tp_rule_pre_gate {",
		`iifname "lo" goto tp_rule`,
		"ether saddr @lan_clients_mac return",
		"ip saddr @lan_clients_v4 return",
		"goto tp_rule",
		"chain dns_redirect_pre_gate {",
		"jump dns_redirect_pre_gate",
		"jump tp_rule_pre_gate",
		"chain tp_out {",
	} {
		if !strings.Contains(redir, want) {
			t.Fatalf("missing %q in nft redirect deny table:\n%s", want, redir)
		}
	}

	// Deny mode in nftRedirect with proxyLocal=false omits tp_out and RETURNs lo/local.
	withMockLanClients(t, configure.TproxyLanClients{
		Mode:       configure.LanClientFilterDeny,
		ProxyLocal: boolPtr(false),
		Entries:    sampleLanClientEntries(),
	})
	redirNoLocal := nftRedirectTable(t, true)
	if strings.Contains(redirNoLocal, "chain tp_out {") {
		t.Fatalf("nft redirect with proxyLocal=false must omit chain tp_out:\n%s", redirNoLocal)
	}
	if !strings.Contains(redirNoLocal, `iifname "lo" return`) || !strings.Contains(redirNoLocal, "fib saddr type local return") {
		t.Fatalf("nft redirect deny with proxyLocal=false must return lo/local:\n%s", redirNoLocal)
	}
}

func TestLegacyCleanCommandsDropGateChainsBeforeTargets(t *testing.T) {
	tproxyClean := (&legacyTproxy{}).GetCleanCommands().Cmds
	if strings.Index(tproxyClean, "iptables -w 2 -t mangle -X TP_PRE_GATE") > strings.Index(tproxyClean, "iptables -w 2 -t mangle -X TP_PRE\n") {
		t.Fatalf("TP_PRE_GATE must be removed before TP_PRE:\n%s", tproxyClean)
	}
	if strings.Index(tproxyClean, "iptables -w 2 -t mangle -X DNS_MARK_PRE_GATE") > strings.Index(tproxyClean, "iptables -w 2 -t mangle -X DNS_MARK\n") {
		t.Fatalf("DNS_MARK_PRE_GATE must be removed before DNS_MARK:\n%s", tproxyClean)
	}

	redirClean := (&legacyRedirect{}).GetCleanCommands().Cmds
	if strings.Index(redirClean, "iptables -w 2 -t nat -X TP_PRE_GATE") > strings.Index(redirClean, "iptables -w 2 -t nat -X TP_PRE\n") {
		t.Fatalf("TP_PRE_GATE must be removed before TP_PRE:\n%s", redirClean)
	}
	if strings.Index(redirClean, "iptables -w 2 -t nat -X DNS_REDIRECT_PRE_GATE") > strings.Index(redirClean, "iptables -w 2 -t nat -X DNS_REDIRECT\n") {
		t.Fatalf("DNS_REDIRECT_PRE_GATE must be removed before DNS_REDIRECT:\n%s", redirClean)
	}
}
