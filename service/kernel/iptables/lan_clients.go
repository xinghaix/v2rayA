package iptables

import (
	"fmt"
	"strings"

	"github.com/v2rayA/v2rayA/db/configure"
)

// Overridden in tests so rule-generation tests stay isolated from SQLite state.
var getTproxyLanClients = configure.GetTproxyLanClients

func lanClientPartitions(cfg configure.TproxyLanClients) (macs, v4s, v6s []string) {
	for _, entry := range cfg.ActiveEntries() {
		val, typ, err := configure.ParseLanClientValue(entry.Value)
		if err != nil {
			continue
		}
		switch typ {
		case configure.LanClientTypeMAC:
			macs = append(macs, val)
		case configure.LanClientTypeIPv4, configure.LanClientTypeCIDR:
			v4s = append(v4s, val)
		case configure.LanClientTypeIPv6:
			v6s = append(v6s, val)
		}
	}
	return macs, v4s, v6s
}

// legacyLanClientGate builds an iptables/ip6tables gate chain that filters
// forwarded LAN sources via --goto (-g), touching no extra fwmark bits.
// When cfg.ShouldProxyLocal() is true, loopback and router-local traffic pass
// through into targetChain; when false, loopback and router-local traffic
// explicitly RETURN so neither allow nor deny mode intercepts host traffic.
//
// When filtering is inactive ("all"), it returns ("", targetChain) so callers
// produce byte-for-byte identical rules to upstream.
func legacyLanClientGate(bin, table, gateChain, targetChain string, cfg configure.TproxyLanClients) (setupCmds string, hookTarget string) {
	if !cfg.IsFilterActive() {
		return "", targetChain
	}
	macs, v4s, v6s := lanClientPartitions(cfg)
	ips := v4s
	if bin == "ip6tables" {
		ips = v6s
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s -w 2 -t %s -N %s\n", bin, table, gateChain)
	if cfg.ShouldProxyLocal() {
		// Preserve router-local traffic and OUTPUT->lo loopback re-entry.
		fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -i lo -g %s\n", bin, table, gateChain, targetChain)
		fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -m addrtype --src-type LOCAL -g %s\n", bin, table, gateChain, targetChain)
	} else {
		// Isolate router-local and loopback traffic from transparent interception.
		fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -i lo -j RETURN\n", bin, table, gateChain)
		fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -m addrtype --src-type LOCAL -j RETURN\n", bin, table, gateChain)
	}

	switch cfg.Mode {
	case configure.LanClientFilterAllow:
		for _, mac := range macs {
			fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -m mac --mac-source %s -g %s\n", bin, table, gateChain, mac, targetChain)
		}
		for _, ip := range ips {
			fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -s %s -g %s\n", bin, table, gateChain, ip, targetChain)
		}
		// Unmatched LAN packets fall off the gate chain and return to PREROUTING.
	case configure.LanClientFilterDeny:
		for _, mac := range macs {
			fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -m mac --mac-source %s -j RETURN\n", bin, table, gateChain, mac)
		}
		for _, ip := range ips {
			fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -s %s -j RETURN\n", bin, table, gateChain, ip)
		}
		fmt.Fprintf(&b, "%s -w 2 -t %s -A %s -g %s\n", bin, table, gateChain, targetChain)
	}
	return b.String(), gateChain
}

// LegacyNatDnsPreroutingCommands builds the nat PREROUTING DNS redirect rules
// for legacy iptables/ip6tables when a LAN client filter is active, ensuring
// bypassed LAN clients reach the router's own resolver (e.g. dnsmasq on :53)
// instead of being redirected to the DNS module port.
func LegacyNatDnsPreroutingCommands(bin, dnsPort string, cfg configure.TproxyLanClients) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s -w 2 -t nat -N DNS_PRE_DO_REDIRECT\n", bin)
	fmt.Fprintf(&b, "%s -w 2 -t nat -A DNS_PRE_DO_REDIRECT -m mark --mark 0x80/0x80 -j RETURN\n", bin)
	fmt.Fprintf(&b, "%s -w 2 -t nat -A DNS_PRE_DO_REDIRECT -p udp --dport 53 -j REDIRECT --to-port %s\n", bin, dnsPort)
	fmt.Fprintf(&b, "%s -w 2 -t nat -A DNS_PRE_DO_REDIRECT -p tcp --dport 53 -j REDIRECT --to-port %s\n", bin, dnsPort)
	gateCmds, target := legacyLanClientGate(bin, "nat", "DNS_PRE_GATE", "DNS_PRE_DO_REDIRECT", cfg)
	b.WriteString(gateCmds)
	fmt.Fprintf(&b, "%s -w 2 -t nat -A PREROUTING -p udp --dport 53 -j %s\n", bin, target)
	fmt.Fprintf(&b, "%s -w 2 -t nat -A PREROUTING -p tcp --dport 53 -j %s\n", bin, target)
	return b.String()
}

func nftLanClientSets(cfg configure.TproxyLanClients, ipv6 bool) (sets string, hasMAC, hasV4, hasV6 bool) {
	if !cfg.IsFilterActive() {
		return "", false, false, false
	}
	macs, v4s, v6s := lanClientPartitions(cfg)
	var b strings.Builder
	if len(macs) > 0 {
		hasMAC = true
		lowerMACs := make([]string, len(macs))
		for i, m := range macs {
			lowerMACs[i] = strings.ToLower(m)
		}
		b.WriteString("\n    set lan_clients_mac {\n        type ether_addr\n        elements = {\n            ")
		b.WriteString(strings.Join(lowerMACs, ",\n            "))
		b.WriteString("\n        }\n    }\n")
	}
	if len(v4s) > 0 {
		hasV4 = true
		b.WriteString("\n    set lan_clients_v4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n        elements = {\n            ")
		b.WriteString(strings.Join(v4s, ",\n            "))
		b.WriteString("\n        }\n    }\n")
	}
	if ipv6 && len(v6s) > 0 {
		hasV6 = true
		b.WriteString("\n    set lan_clients_v6 {\n        type ipv6_addr\n        flags interval\n        auto-merge\n        elements = {\n            ")
		b.WriteString(strings.Join(v6s, ",\n            "))
		b.WriteString("\n        }\n    }\n")
	}
	return b.String(), hasMAC, hasV4, hasV6
}

func nftLanClientGateChain(chainName, targetChain string, cfg configure.TproxyLanClients, hasMAC, hasV4, hasV6 bool) string {
	if !cfg.IsFilterActive() {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "    chain %s {\n", chainName)
	if cfg.ShouldProxyLocal() {
		fmt.Fprintf(&b, "        iifname \"lo\" goto %s\n", targetChain)
		fmt.Fprintf(&b, "        fib saddr type local goto %s\n", targetChain)
	} else {
		b.WriteString("        iifname \"lo\" return\n")
		b.WriteString("        fib saddr type local return\n")
	}
	switch cfg.Mode {
	case configure.LanClientFilterAllow:
		if hasMAC {
			fmt.Fprintf(&b, "        ether saddr @lan_clients_mac goto %s\n", targetChain)
		}
		if hasV4 {
			fmt.Fprintf(&b, "        ip saddr @lan_clients_v4 goto %s\n", targetChain)
		}
		if hasV6 {
			fmt.Fprintf(&b, "        ip6 saddr @lan_clients_v6 goto %s\n", targetChain)
		}
	case configure.LanClientFilterDeny:
		if hasMAC {
			b.WriteString("        ether saddr @lan_clients_mac return\n")
		}
		if hasV4 {
			b.WriteString("        ip saddr @lan_clients_v4 return\n")
		}
		if hasV6 {
			b.WriteString("        ip6 saddr @lan_clients_v6 return\n")
		}
		fmt.Fprintf(&b, "        goto %s\n", targetChain)
	}
	b.WriteString("    }\n\n")
	return b.String()
}
