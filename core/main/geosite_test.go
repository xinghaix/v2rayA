package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/v2rayA/v2raya-core/dns"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func TestGeositeStreamResolverParsesTagsWithoutMaterializingStructs(t *testing.T) {
	dir := t.TempDir()
	list := &geodata.GeoSiteList{
		Entry: []*geodata.GeoSite{
			{
				Code: "PRIVATE",
				Domain: []*geodata.Domain{
					{Type: geodata.Domain_Domain, Value: "local"},
					{Type: geodata.Domain_Full, Value: "router.lan"},
				},
			},
			{
				Code: "CN",
				Domain: []*geodata.Domain{
					{Type: geodata.Domain_Domain, Value: "baidu.com", Attribute: []*geodata.Domain_Attribute{{Key: "cn"}}},
					{Type: geodata.Domain_Full, Value: "exact.qq.com"},
					{Type: geodata.Domain_Regex, Value: `^cdn-\d+\.cn$`},
					{Type: geodata.Domain_Substr, Value: "ignored-substr"},
				},
			},
		},
	}
	raw, err := proto.Marshal(list)
	if err != nil {
		t.Fatalf("marshal geosite list: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), raw, 0600); err != nil {
		t.Fatalf("write geosite.dat: %v", err)
	}

	t.Setenv("XRAY_LOCATION_ASSET", dir)
	clearGeositeCache()
	t.Cleanup(clearGeositeCache)

	var exacts, suffixes, regexes, keywords []string
	handled := geositeStreamResolver("cn", func(kind dns.GeositeEntryKind, value []byte) {
		switch kind {
		case dns.GeositeEntryExact:
			exacts = append(exacts, string(value))
		case dns.GeositeEntrySuffix:
			suffixes = append(suffixes, string(value))
		case dns.GeositeEntryRegex:
			regexes = append(regexes, string(value))
		case dns.GeositeEntryKeyword:
			keywords = append(keywords, string(value))
		}
	})
	if !handled {
		t.Fatal("expected geositeStreamResolver to report handled=true")
	}
	if !reflect.DeepEqual(exacts, []string{"exact.qq.com"}) {
		t.Fatalf("exacts = %v, want [exact.qq.com]", exacts)
	}
	if !reflect.DeepEqual(suffixes, []string{"baidu.com"}) {
		t.Fatalf("suffixes = %v, want [baidu.com]", suffixes)
	}
	if !reflect.DeepEqual(regexes, []string{`^cdn-\d+\.cn$`}) {
		t.Fatalf("regexes = %v, want [^cdn-\\d+\\.cn$]", regexes)
	}
	if !reflect.DeepEqual(keywords, []string{"ignored-substr"}) {
		t.Fatalf("keywords = %v, want [ignored-substr]", keywords)
	}

	// Second lookup should hit the raw-frame cache and slice wrapper must agree.
	doms, suffs := geositeResolver("cn")
	if !reflect.DeepEqual(doms, []string{"exact.qq.com", `regexp:^cdn-\d+\.cn$`, "keyword:ignored-substr"}) || !reflect.DeepEqual(suffs, []string{"baidu.com"}) {
		t.Fatalf("geositeResolver(cn) = (%v, %v)", doms, suffs)
	}

	// Missing tag must not panic or return entries.
	missDoms, missSuffs := geositeResolver("nonexistent-tag")
	if len(missDoms) != 0 || len(missSuffs) != 0 {
		t.Fatalf("unexpected entries for missing tag: (%v, %v)", missDoms, missSuffs)
	}
}

func TestGeositeExternalMatcherSharesDomainRegAndSupportsAttrsAndSubstr(t *testing.T) {
	dir := t.TempDir()
	geositeList := &geodata.GeoSiteList{
		Entry: []*geodata.GeoSite{
			{
				Code: "GOOGLE",
				Domain: []*geodata.Domain{
					{Type: geodata.Domain_Domain, Value: "google.com"},
					{Type: geodata.Domain_Domain, Value: "google.cn", Attribute: []*geodata.Domain_Attribute{{Key: "cn"}}},
					{Type: geodata.Domain_Substr, Value: "gstatic-token"},
					{Type: geodata.Domain_Full, Value: "exact.google.example"},
				},
			},
		},
	}
	raw, err := proto.Marshal(geositeList)
	if err != nil {
		t.Fatalf("marshal geosite: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), raw, 0600); err != nil {
		t.Fatalf("write geosite.dat: %v", err)
	}

	customList := &geodata.GeoSiteList{
		Entry: []*geodata.GeoSite{
			{
				Code: "GFW",
				Domain: []*geodata.Domain{
					{Type: geodata.Domain_Domain, Value: "blocked.example"},
				},
			},
		},
	}
	customRaw, err := proto.Marshal(customList)
	if err != nil {
		t.Fatalf("marshal custom geosite: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LoyalsoldierSite.dat"), customRaw, 0600); err != nil {
		t.Fatalf("write LoyalsoldierSite.dat: %v", err)
	}

	t.Setenv("XRAY_LOCATION_ASSET", dir)
	if err := geodata.DomainReg.Reload(); err != nil {
		t.Fatalf("DomainReg.Reload: %v", err)
	}

	// Build through Router with geositeExternalMatcher (same path as production DNS).
	upstreams := []dns.UpstreamConfig{
		{ID: "direct", Addr: "223.5.5.5:53", ProxyTag: "direct"},
		{ID: "proxy", Addr: "8.8.8.8:53", ProxyTag: "proxy"},
	}
	rules := []*dns.DnsRule{
		{ID: "google-cn-attr", Domain: []string{"geosite:google@cn"}, Upstream: "direct"},
		{ID: "missing-tag", Domain: []string{"geosite:does-not-exist"}, Upstream: "direct"},
		{ID: "google-all", Domain: []string{"geosite:google"}, Upstream: "proxy"},
		{ID: "custom-gfw", Domain: []string{"ext:LoyalsoldierSite.dat:gfw"}, Upstream: "proxy"},
	}
	router, err := dns.NewRouterWithResolvers(rules, upstreams, []string{"direct"}, "single", nil, nil, geositeExternalMatcher)
	if err != nil {
		t.Fatalf("NewRouterWithResolvers: %v", err)
	}

	cases := []struct {
		domain       string
		wantUpstream string
		wantRuleID   string
	}{
		{"www.google.cn.", "direct", "google-cn-attr"},
		{"WWW.GOOGLE.COM.", "proxy", "google-all"},
		{"sub.gstatic-token.example.", "proxy", "google-all"}, // Domain_Substr matched
		{"exact.google.example.", "proxy", "google-all"},
		{"api.blocked.example.", "proxy", "custom-gfw"}, // ext: file matched
		{"unmatched.example.", "direct", ""},            // missing-tag failed closed, did NOT hijack
	}
	for _, tc := range cases {
		res := router.Route(&dns.DnsQuery{Name: tc.domain, QType: dns.TypeA})
		if res.UpstreamID != tc.wantUpstream || res.RuleID != tc.wantRuleID {
			t.Errorf("Route(%q) = (upstream=%q, rule=%q), want (upstream=%q, rule=%q)",
				tc.domain, res.UpstreamID, res.RuleID, tc.wantUpstream, tc.wantRuleID)
		}
	}
}
