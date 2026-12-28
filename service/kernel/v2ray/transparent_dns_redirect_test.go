package v2ray

import (
	"errors"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/iptables"
)

func TestDNSRedirectPolicyByPlatformAndMode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		goos      string
		mode      configure.TransparentType
		autoRoute bool
		install   bool
		required  bool
	}{
		{"linux tproxy", "linux", configure.TransparentTproxy, false, true, true},
		{"linux redirect", "linux", configure.TransparentRedirect, false, true, true},
		{"linux system proxy", "linux", configure.TransparentSystemProxy, false, true, false},
		{"linux automatic tun", "linux", configure.TransparentTun, true, true, false},
		{"linux manual tun", "linux", configure.TransparentTun, false, false, false},
		{"macOS system proxy", "darwin", configure.TransparentSystemProxy, false, false, false},
		{"Windows system proxy", "windows", configure.TransparentSystemProxy, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setting := &configure.Setting{TransparentType: tc.mode, TunAutoRoute: tc.autoRoute}
			install, required := dnsRedirectPolicy(tc.goos, setting)
			if install != tc.install || required != tc.required {
				t.Fatalf("got install=%v required=%v, want install=%v required=%v", install, required, tc.install, tc.required)
			}
		})
	}
}

// With the opt-out on no platform installs the DNS REDIRECT rules; there is
// no DNS module for them to feed.
func TestDNSRedirectPolicyIsOffWithoutHijack(t *testing.T) {
	for _, tc := range []struct {
		goos      string
		mode      configure.TransparentType
		autoRoute bool
	}{
		{"linux", configure.TransparentTproxy, false},
		{"linux", configure.TransparentRedirect, false},
		{"linux", configure.TransparentSystemProxy, false},
		{"linux", configure.TransparentTun, true},
		{"linux", configure.TransparentTun, false},
		{"darwin", configure.TransparentTun, true},
		{"windows", configure.TransparentTun, true},
	} {
		setting := &configure.Setting{
			TransparentType: tc.mode,
			TunAutoRoute:    tc.autoRoute,
			DnsHijack:       configure.No,
		}
		if install, required := dnsRedirectPolicy(tc.goos, setting); install || required {
			t.Fatalf("%s %s: install=%v required=%v, want neither", tc.goos, tc.mode, install, required)
		}
	}
}

func TestRunDNSRedirectKeepsLegacyStartupBestEffort(t *testing.T) {
	want := errors.New("legacy NAT command failed")
	steps, cleaned := 0, false
	setter := iptables.Setter{
		PreFunc: func() error {
			steps++
			return want
		},
		AfterFunc: func() error {
			steps++
			return nil
		},
	}
	if err := runDNSRedirect(setter, false, true, func() { cleaned = true }); err != nil {
		t.Fatalf("legacy DNS failure must not abort core startup: %v", err)
	}
	if steps != 2 || !cleaned {
		t.Fatalf("legacy batch did not complete and clean partial state: steps=%d cleaned=%v", steps, cleaned)
	}
}

func TestRunDNSRedirectFailsNftStartup(t *testing.T) {
	want := errors.New("nft DNS setup failed")
	continued, cleaned := false, false
	setter := iptables.Setter{
		PreFunc: func() error { return want },
		AfterFunc: func() error {
			continued = true
			return nil
		},
	}
	if err := runDNSRedirect(setter, true, true, func() { cleaned = true }); !errors.Is(err, want) {
		t.Fatalf("nft failure must abort startup: %v", err)
	}
	if continued || cleaned {
		t.Fatalf("nft startup continued after failure: continued=%v cleaned=%v", continued, cleaned)
	}
}

func TestRunDNSRedirectKeepsSystemProxyStartupBestEffort(t *testing.T) {
	want := errors.New("nft DNS setup failed")
	cleaned := false
	setter := iptables.Setter{PreFunc: func() error { return want }}
	if err := runDNSRedirect(setter, true, false, func() { cleaned = true }); err != nil {
		t.Fatalf("system proxy must start without nft DNS redirect: %v", err)
	}
	if cleaned {
		t.Fatal("nft setup already cleans its own table; legacy cleanup must not run")
	}
}

func TestLegacyDNSRedirectInstallsMarkExemptionBeforeRedirect(t *testing.T) {
	cmds := legacyDNSRedirectCommands("52353", true)
	for _, bin := range []string{"iptables", "ip6tables"} {
		for _, chain := range []string{"OUTPUT", "PREROUTING"} {
			retRule := bin + " -w 2 -t nat -I " + chain + " -m mark --mark 0x80/0x80 -j RETURN"
			udpRule := bin + " -w 2 -t nat -A " + chain + " -p udp --dport 53 -j REDIRECT --to-port 52353"
			tcpRule := bin + " -w 2 -t nat -A " + chain + " -p tcp --dport 53 -j REDIRECT --to-port 52353"
			retIdx := strings.Index(cmds, retRule)
			udpIdx := strings.Index(cmds, udpRule)
			tcpIdx := strings.Index(cmds, tcpRule)
			if retIdx < 0 || udpIdx < 0 || tcpIdx < 0 {
				t.Fatalf("missing expected rules for %s %s in:\n%s", bin, chain, cmds)
			}
			if retIdx > udpIdx || retIdx > tcpIdx {
				t.Fatalf("%s %s mark 0x80 RETURN must be installed before REDIRECT:\n%s", bin, chain, cmds)
			}
		}
	}
	if strings.Contains(legacyDNSRedirectCommands("52353", false), "ip6tables") {
		t.Fatal("ipv6=false must not emit ip6tables commands")
	}
}

func TestLegacyDNSRedirectWithLanClientFilter(t *testing.T) {
	// Default allow mode has proxyLocal=false: no nat OUTPUT rules at all.
	cfg := configure.TproxyLanClients{
		Mode: configure.LanClientFilterAllow,
		Entries: []configure.LanClientEntry{
			{Value: "A4:83:E7:2B:91:04", Type: configure.LanClientTypeMAC, Enabled: true},
			{Value: "192.168.2.10", Type: configure.LanClientTypeIPv4, Enabled: true},
		},
	}
	cmds := legacyDNSRedirectCommandsWithClients("52353", true, cfg)
	for _, want := range []string{
		"iptables -w 2 -t nat -I PREROUTING -m mark --mark 0x80/0x80 -j RETURN",
		"iptables -w 2 -t nat -N DNS_PRE_DO_REDIRECT",
		"iptables -w 2 -t nat -A DNS_PRE_DO_REDIRECT -m mark --mark 0x80/0x80 -j RETURN",
		"iptables -w 2 -t nat -A DNS_PRE_DO_REDIRECT -p udp --dport 53 -j REDIRECT --to-port 52353",
		"iptables -w 2 -t nat -A DNS_PRE_GATE -i lo -j RETURN",
		"iptables -w 2 -t nat -A DNS_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -g DNS_PRE_DO_REDIRECT",
		"iptables -w 2 -t nat -A DNS_PRE_GATE -s 192.168.2.10 -g DNS_PRE_DO_REDIRECT",
		"iptables -w 2 -t nat -A PREROUTING -p udp --dport 53 -j DNS_PRE_GATE",
		"ip6tables -w 2 -t nat -A DNS_PRE_GATE -i lo -j RETURN",
		"ip6tables -w 2 -t nat -A DNS_PRE_GATE -m mac --mac-source A4:83:E7:2B:91:04 -g DNS_PRE_DO_REDIRECT",
		"ip6tables -w 2 -t nat -A PREROUTING -p tcp --dport 53 -j DNS_PRE_GATE",
	} {
		if !strings.Contains(cmds, want) {
			t.Fatalf("missing %q in filtered DNS redirect (proxyLocal=false) commands:\n%s", want, cmds)
		}
	}
	for _, forbidden := range []string{
		"iptables -w 2 -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT",
		"iptables -w 2 -t nat -A OUTPUT",
		"iptables -w 2 -t nat -I OUTPUT",
		"ip6tables -w 2 -t nat -A OUTPUT",
		"ip6tables -w 2 -t nat -I OUTPUT",
	} {
		if strings.Contains(cmds, forbidden) {
			t.Fatalf("unexpected %q in filtered DNS redirect (proxyLocal=false) commands:\n%s", forbidden, cmds)
		}
	}

	// Explicit proxyLocal=true re-enables nat OUTPUT rules.
	proxyLocalTrue := true
	cfg.ProxyLocal = &proxyLocalTrue
	cmdsLocal := legacyDNSRedirectCommandsWithClients("52353", true, cfg)
	for _, want := range []string{
		"iptables -w 2 -t nat -I OUTPUT -m mark --mark 0x80/0x80 -j RETURN",
		"iptables -w 2 -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-port 52353",
		"iptables -w 2 -t nat -A DNS_PRE_GATE -i lo -g DNS_PRE_DO_REDIRECT",
		"ip6tables -w 2 -t nat -A OUTPUT -p tcp --dport 53 -j REDIRECT --to-port 52353",
	} {
		if !strings.Contains(cmdsLocal, want) {
			t.Fatalf("missing %q in filtered DNS redirect (proxyLocal=true) commands:\n%s", want, cmdsLocal)
		}
	}
}


