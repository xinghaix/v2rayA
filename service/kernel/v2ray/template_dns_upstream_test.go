package v2ray

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
)

func TestCheckDnsUpstream(t *testing.T) {
	ok := []string{"8.8.8.8", "8.8.8.8:53", "localhost", "dns.google", "tcp://8.8.8.8", "tls://dns.google", "tls://1.1.1.1:853", "udp://[2001:4860:4860::8888]:53", "https://dns.google/dns-query", "https://1.1.1.1/dns-query"}
	for _, u := range ok {
		if err := CheckDnsUpstream(u); err != nil {
			t.Errorf("%q rejected: %v", u, err)
		}
	}
	bad := []string{"", "https://", "quic://dns.adguard.com", "ftp://x", "tls://"}
	for _, u := range bad {
		if err := CheckDnsUpstream(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestDnsModuleBootstrapExcludesProxiedUpstreams(t *testing.T) {
	previous := configure.GetDnsRulesNotNil()
	t.Cleanup(func() { _ = configure.SetDnsRules(previous) })
	prevSystemDns := systemDnsServersFn
	systemDnsServersFn = func() []string { return nil }
	t.Cleanup(func() { systemDnsServersFn = prevSystemDns })

	rules := []configure.DnsRule{
		{Server: "localhost", Domains: "geosite:private", Outbound: "direct"},
		{Server: "https://dns.alidns.com/dns-query", Domains: "geosite:cn", Outbound: "direct"},
		{Server: "HTTPS://223.5.5.5/dns-query", Domains: "domain:alidns.test", Outbound: "direct"},
		{Server: "UDP://114.114.114.114", Domains: "domain:udp.test", Outbound: "direct"},
		{Server: "TLS://dns.quad9.net", Domains: "domain:quad9.test", Outbound: "direct"},
		{Server: "tls://cloudflare-dns.com", Domains: "domain:cf.test", Outbound: "PROXY-JP"},
		{Server: "https://dns.google/dns-query", Domains: "", Outbound: "proxy"},
	}
	if err := configure.SetDnsRules(rules); err != nil {
		t.Fatal(err)
	}

	tmpl := baseTemplate(t, dnsModeSetting(configure.DnsModeService))
	if err := tmpl.setDNS(nil); err != nil {
		t.Fatal(err)
	}

	var cfg struct {
		Bootstrap []string `json:"bootstrap"`
		Upstreams []struct {
			ID       string `json:"id"`
			Addr     string `json:"addr"`
			Protocol string `json:"protocol"`
			ProxyTag string `json:"proxy_tag"`
		} `json:"upstreams"`
	}
	if err := json.Unmarshal(tmpl.DnsModuleConfig, &cfg); err != nil {
		t.Fatal(err)
	}

	wantBootstrap := []string{"dns.alidns.com", "dns.quad9.net"}
	if !reflect.DeepEqual(cfg.Bootstrap, wantBootstrap) {
		t.Fatalf("bootstrap = %v, want %v (proxied domains and IP literals must be excluded)", cfg.Bootstrap, wantBootstrap)
	}

	type wantUpstream struct {
		addr     string
		protocol string
		proxyTag string
	}
	wantUpstreams := []wantUpstream{
		{"127.0.0.1:53", "udp", "direct"},
		{"https://dns.alidns.com/dns-query", "https", "direct"},
		{"https://223.5.5.5/dns-query", "https", "direct"},
		{"114.114.114.114:53", "udp", "direct"},
		{"dns.quad9.net:853", "tcp-tls", "direct"},
		{"cloudflare-dns.com:853", "tcp-tls", "PROXY-JP"},
		{"https://dns.google/dns-query", "https", "proxy"},
	}
	if len(cfg.Upstreams) != len(wantUpstreams) {
		t.Fatalf("upstreams len = %d, want %d: %+v", len(cfg.Upstreams), len(wantUpstreams), cfg.Upstreams)
	}
	for i, want := range wantUpstreams {
		got := cfg.Upstreams[i]
		if got.Addr != want.addr || got.Protocol != want.protocol || got.ProxyTag != want.proxyTag {
			t.Fatalf("upstream[%d] = %+v, want %+v", i, got, want)
		}
	}
}

func TestDnsModuleLocalhostResolvesToSystemDns(t *testing.T) {
	previous := configure.GetDnsRulesNotNil()
	t.Cleanup(func() { _ = configure.SetDnsRules(previous) })
	prevSystemDns := systemDnsServersFn
	t.Cleanup(func() { systemDnsServersFn = prevSystemDns })

	if err := configure.SetDnsRules([]configure.DnsRule{
		{Server: "localhost", Domains: "geosite:private", Outbound: "direct"},
		{Server: "223.5.5.5", Domains: "", Outbound: "direct"},
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		systemDns []string
		wantAddr  string
	}{
		{name: "router DNS skipping own hijack IP", systemDns: []string{"127.2.0.17:53", "192.168.2.1:53"}, wantAddr: "192.168.2.1:53"},
		{name: "systemd-resolved stub", systemDns: []string{"127.0.0.53:53"}, wantAddr: "127.0.0.53:53"},
		{name: "fallback when no usable system DNS", systemDns: []string{"127.2.0.17:53"}, wantAddr: "127.0.0.1:53"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			systemDnsServersFn = func() []string { return tc.systemDns }
			tmpl := baseTemplate(t, dnsModeSetting(configure.DnsModeService))
			if err := tmpl.setDNS(nil); err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Upstreams []struct {
					ID   string `json:"id"`
					Addr string `json:"addr"`
				} `json:"upstreams"`
			}
			if err := json.Unmarshal(tmpl.DnsModuleConfig, &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Upstreams) < 1 || cfg.Upstreams[0].Addr != tc.wantAddr {
				t.Fatalf("upstreams = %+v, want upstream-0 = %q", cfg.Upstreams, tc.wantAddr)
			}
		})
	}
}

func TestDnsModuleMultiUpstreamOrderedFallbackAndParallel(t *testing.T) {
	previous := configure.GetDnsRulesNotNil()
	t.Cleanup(func() { _ = configure.SetDnsRules(previous) })

	rules := []configure.DnsRule{
		{
			Server:   "https://dns.alidns.com/dns-query",
			Upstreams: []string{
				"https://dns.alidns.com/dns-query",
				"https://doh.pub/dns-query",
			},
			Domains:  "geosite:cn",
			Outbound: "direct",
			Policy:   "fallback",
		},
		{
			Server: "https://cloudflare-dns.com/dns-query",
			Upstreams: []string{
				"https://cloudflare-dns.com/dns-query",
				"https://dns.google/dns-query",
			},
			Domains:  "",
			Outbound: "proxy",
			Policy:   "parallel",
		},
	}
	if err := configure.SetDnsRules(rules); err != nil {
		t.Fatal(err)
	}

	tmpl := baseTemplate(t, dnsModeSetting(configure.DnsModeService))
	if err := tmpl.setDNS(nil); err != nil {
		t.Fatal(err)
	}

	var cfg struct {
		Bootstrap        []string `json:"bootstrap"`
		DefaultUpstream  string   `json:"default_upstream"`
		DefaultUpstreams []string `json:"default_upstreams"`
		DefaultPolicy    string   `json:"default_policy"`
		Upstreams        []struct {
			ID       string `json:"id"`
			Addr     string `json:"addr"`
			Protocol string `json:"protocol"`
			ProxyTag string `json:"proxy_tag"`
		} `json:"upstreams"`
		Rules []struct {
			Upstream  string   `json:"upstream"`
			Upstreams []string `json:"upstreams"`
			Policy    string   `json:"policy"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(tmpl.DnsModuleConfig, &cfg); err != nil {
		t.Fatal(err)
	}

	// Both direct DoH domains must be bootstrapped; neither proxied DoH domain may leak in.
	wantBootstrap := []string{"dns.alidns.com", "doh.pub"}
	if !reflect.DeepEqual(cfg.Bootstrap, wantBootstrap) {
		t.Fatalf("bootstrap = %v, want %v", cfg.Bootstrap, wantBootstrap)
	}

	if len(cfg.Rules) != 1 {
		t.Fatalf("expected 1 matched rule, got %d", len(cfg.Rules))
	}
	if cfg.Rules[0].Upstream != "upstream-0" || !reflect.DeepEqual(cfg.Rules[0].Upstreams, []string{"upstream-0", "upstream-1"}) || cfg.Rules[0].Policy != "fallback" {
		t.Fatalf("matched rule = %+v", cfg.Rules[0])
	}

	if cfg.DefaultUpstream != "upstream-2" || !reflect.DeepEqual(cfg.DefaultUpstreams, []string{"upstream-2", "upstream-3"}) || cfg.DefaultPolicy != "parallel" {
		t.Fatalf("default catch-all = upstream=%q upstreams=%v policy=%q", cfg.DefaultUpstream, cfg.DefaultUpstreams, cfg.DefaultPolicy)
	}

	// Multiple separate catch-all rules accumulate in exact rule order with fallback semantics.
	if err := configure.SetDnsRules([]configure.DnsRule{
		{Server: "https://dns.google/dns-query", Domains: "", Outbound: "proxy"},
		{Server: "https://cloudflare-dns.com/dns-query", Domains: "", Outbound: "proxy"},
	}); err != nil {
		t.Fatal(err)
	}
	tmpl2 := baseTemplate(t, dnsModeSetting(configure.DnsModeService))
	if err := tmpl2.setDNS(nil); err != nil {
		t.Fatal(err)
	}
	cfg.DefaultUpstreams = nil
	cfg.DefaultPolicy = ""
	if err := json.Unmarshal(tmpl2.DnsModuleConfig, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultUpstream != "upstream-0" || !reflect.DeepEqual(cfg.DefaultUpstreams, []string{"upstream-0", "upstream-1"}) || cfg.DefaultPolicy != "fallback" {
		t.Fatalf("multi catch-all = upstream=%q upstreams=%v policy=%q", cfg.DefaultUpstream, cfg.DefaultUpstreams, cfg.DefaultPolicy)
	}
}
