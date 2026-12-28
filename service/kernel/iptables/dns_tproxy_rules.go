package iptables

import "fmt"

// The DNS fragments below keep port 53 out of the generic TPROXY rules and
// let nat PREROUTING/OUTPUT REDIRECT hand queries to the DNS module's ordinary
// sockets (preserving conntrack source un-NAT for LAN replies and avoiding
// saving 0x40 on DNS conntrack entries under CONNMARK fallback). When DNS
// interception is off, port 53 still returns early from TP_RULE and no nat
// REDIRECT is installed, so queries pass through untouched.

func legacyDnsRuleBypass(bin string) string {
	return fmt.Sprintf(`%s -w 2 -t mangle -A TP_RULE -p udp --dport 53 -j RETURN
%s -w 2 -t mangle -A TP_RULE -p tcp --dport 53 -j RETURN
`, bin, bin)
}

// legacyTproxyDNSBypass lets locally redirected port-52353 queries reach the
// DNS listener and incoming port-53 queries reach nat PREROUTING REDIRECT
// without being intercepted by the generic TPROXY rules on :52345.
func legacyTproxyDNSBypass(bin string, dnsHijack bool) string {
	if !dnsHijack {
		return ""
	}
	return fmt.Sprintf(`# 本机 DNS 查询在 nat OUTPUT 已被 REDIRECT 改写端口（53→52353），经 lo 重入时放行；
# 入站 53 端口查询同样放行交由 nat PREROUTING REDIRECT 送到普通 socket 的 DNS 模块
%s -w 2 -t mangle -A TP_PRE -p tcp --dport 52353 -j RETURN
%s -w 2 -t mangle -A TP_PRE -p udp --dport 52353 -j RETURN
%s -w 2 -t mangle -A TP_PRE -p tcp --dport 53 -j RETURN
%s -w 2 -t mangle -A TP_PRE -p udp --dport 53 -j RETURN
`, bin, bin, bin, bin)
}

// nftDnsEarlyBypass must precede conntrack restoration for the same reason as
// legacyDnsEarlyBypass: a stale mark must not send port 53 to generic TPROXY.
func nftDnsEarlyBypass(dnsHijack bool) string {
	if dnsHijack {
		return ""
	}
	return `        meta l4proto { tcp, udp } th dport 53 return
`
}

// The DNS module uses ordinary sockets. Redirect marked incoming queries so
// conntrack also gives replies the address and port requested by the client.
func nftTproxyDNSChains(dnsHijack bool) string {
	if !dnsHijack {
		return ""
	}
	return `    chain dns_prerouting {
        type nat hook prerouting priority dstnat - 5; policy accept;
        meta nfproto { ipv4, ipv6 } meta l4proto { tcp, udp } mark & 0xc0 == 0x40 th dport 53 redirect to :52353
    }

    chain dns_mark {
        meta mark & 0x80 == 0x80 return
        meta mark set mark | 0x40
        return
    }

`
}

// nftDnsMarkHooks are the statements that jump into dns_mark ahead of the
// generic transparent proxy rules.
func nftDnsMarkHooks(dnsHijack bool) string {
	return nftDnsMarkHooksWithTarget(dnsHijack, "dns_mark")
}

func nftDnsMarkHooksWithTarget(dnsHijack bool, target string) string {
	if !dnsHijack {
		return ""
	}
	return fmt.Sprintf(`        # DNS 规则必须在透明代理规则之前匹配
        meta nfproto { ipv4, ipv6 } meta l4proto { tcp, udp } th dport 53 jump %s
`, target)
}

// Let incoming queries reach prerouting NAT and locally redirected queries
// reach the DNS listener without assigning them to the transparent socket.
func nftTproxyDNSBypass(dnsHijack bool) string {
	if !dnsHijack {
		return ""
	}
	return `        meta l4proto { tcp, udp } th dport 52353 return
        meta l4proto { tcp, udp } th dport 53 return
`
}
