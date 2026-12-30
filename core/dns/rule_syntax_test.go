package dns

import "testing"

func TestSplitDNSDomainSyntaxesAndFailClosedUnresolvedRule(t *testing.T) {
	upstreams := []UpstreamConfig{
		{ID: "direct", Addr: "223.5.5.5:53", ProxyTag: "direct"},
		{ID: "proxy", Addr: "8.8.8.8:53", ProxyTag: "proxy"},
	}
	rules := []*DnsRule{
		// Unresolved geosite must fail closed rather than becoming a catch-all direct rule.
		{ID: "broken-geosite", Domain: []string{"geosite:missing"}, Upstream: "direct"},
		{
			ID:       "prefix-rules",
			Domain:   []string{"full:exact.example.com", "domain:suf.example.org", "keyword:mycorp-internal", `regexp:^edge-[0-9]+\.cdn\.net$`},
			Upstream: "proxy",
		},
		{
			ID:            "explicit-keyword",
			DomainKeyword: []string{"secret-saas"},
			Upstream:      "proxy",
		},
	}

	router, err := NewRouterWithResolvers(rules, upstreams, []string{"direct"}, "single", nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterWithResolvers: %v", err)
	}

	cases := []struct {
		domain       string
		wantUpstream string
		wantRuleID   string
	}{
		{"exact.example.com.", "proxy", "prefix-rules"},
		{"sub.exact.example.com.", "direct", ""}, // full: must not match subdomains
		{"suf.example.org.", "proxy", "prefix-rules"},
		{"a.b.suf.example.org.", "proxy", "prefix-rules"},
		{"notsuf.example.org.", "direct", ""}, // domain: boundary respected
		{"api.MYCORP-INTERNAL.io.", "proxy", "prefix-rules"},
		{"edge-42.cdn.net.", "proxy", "prefix-rules"},
		{"app.secret-saas.cloud.", "proxy", "explicit-keyword"},
		{"unrelated.example.net.", "direct", ""}, // broken-geosite did NOT hijack
	}

	for _, tc := range cases {
		res := router.Route(&DnsQuery{Name: tc.domain, QType: TypeA})
		if res.UpstreamID != tc.wantUpstream || res.RuleID != tc.wantRuleID {
			t.Errorf("Route(%q) = (upstream=%q, rule=%q), want (upstream=%q, rule=%q)",
				tc.domain, res.UpstreamID, res.RuleID, tc.wantUpstream, tc.wantRuleID)
		}
	}
}
