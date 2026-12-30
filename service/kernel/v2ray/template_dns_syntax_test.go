package v2ray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
)

func TestSameRuntimeAssetAndTemplateDNSSyntaxParsing(t *testing.T) {
	dir := t.TempDir()
	geositePath := filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(geositePath, []byte("geosite"), 0600); err != nil {
		t.Fatalf("write geosite.dat: %v", err)
	}
	symlinkPath := filepath.Join(dir, "LoyalsoldierSite.dat")
	if err := os.Symlink(geositePath, symlinkPath); err != nil {
		t.Fatalf("symlink LoyalsoldierSite.dat: %v", err)
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)

	if !asset.SameRuntimeAsset("LoyalsoldierSite.dat", "geosite.dat") {
		t.Fatal("expected symlinked LoyalsoldierSite.dat and geosite.dat to be reported as same file")
	}

	setupActiveOutboundTest(t, []string{"proxy"}, "proxy")
	prevRules := configure.GetDnsRulesNotNil()
	t.Cleanup(func() {
		_ = configure.SetDnsRules(prevRules)
	})
	if err := configure.SetDnsRules([]configure.DnsRule{
		{
			RuleID:   "syntax-test",
			Domain:   "full:exact.test\ndomain:suf.test\nkeyword:corp-key\nregexp:^node-[0-9]+\\.test$\next:LoyalsoldierSite.dat:geolocation-!cn\ngeosite:google@cn",
			Server:   "8.8.8.8",
			Outbound: "proxy",
		},
		{
			RuleID:   "fallback",
			Server:   "223.5.5.5",
			Outbound: "direct",
		},
	}); err != nil {
		t.Fatalf("SetDnsRules: %v", err)
	}

	setting := configure.NewSetting()
	setting.DnsMode = configure.DnsModeService
	setting.RulePortMode = configure.WhitelistMode
	setting.Transparent = configure.TransparentClose

	tmpl, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
	if err != nil {
		t.Fatalf("NewTemplate: %v", err)
	}
	defer tmpl.Close()

	// Routing whitelist rule should normalize to geosite:geolocation-!cn when symlinked to geosite.dat.
	foundNormalizedWhitelist := false
	for _, r := range tmpl.Routing.Rules {
		if r.RuleTag == "whitelist:geolocation-!cn" && slices.Equal(r.Domain, []string{"geosite:geolocation-!cn"}) {
			foundNormalizedWhitelist = true
		}
	}
	if !foundNormalizedWhitelist {
		t.Fatalf("expected whitelist:geolocation-!cn to normalize to geosite:geolocation-!cn when symlinked")
	}

	// DNS rule should split domain/suffix/keyword/regex properly.
	var cfg struct {
		Rules []struct {
			ID            string   `json:"id"`
			Domain        []string `json:"domain"`
			DomainSuffix  []string `json:"domain_suffix"`
			DomainKeyword []string `json:"domain_keyword"`
			DomainRegex   []string `json:"domain_regex"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(tmpl.DnsModuleConfig, &cfg); err != nil {
		t.Fatalf("unmarshal DnsModuleConfig: %v", err)
	}
	foundRule := false
	for _, rc := range cfg.Rules {
		if rc.ID != "syntax-test" {
			continue
		}
		foundRule = true
		if !slices.Equal(rc.Domain, []string{"exact.test", "geosite:geolocation-!cn", "geosite:google@cn"}) {
			t.Errorf("domain = %v", rc.Domain)
		}
		if !slices.Equal(rc.DomainSuffix, []string{"suf.test"}) {
			t.Errorf("domain_suffix = %v", rc.DomainSuffix)
		}
		if !slices.Equal(rc.DomainKeyword, []string{"corp-key"}) {
			t.Errorf("domain_keyword = %v", rc.DomainKeyword)
		}
		if !slices.Equal(rc.DomainRegex, []string{`^node-[0-9]+\.test$`}) {
			t.Errorf("domain_regex = %v", rc.DomainRegex)
		}
	}
	if !foundRule {
		t.Fatalf("syntax-test rule not found in %+v", cfg.Rules)
	}

	// Replace symlink with a distinct regular file: must NOT normalize.
	if err := os.Remove(symlinkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.WriteFile(symlinkPath, []byte("separate-gfwlist"), 0600); err != nil {
		t.Fatalf("write separate LoyalsoldierSite.dat: %v", err)
	}
	if asset.SameRuntimeAsset("LoyalsoldierSite.dat", "geosite.dat") {
		t.Fatal("distinct LoyalsoldierSite.dat and geosite.dat must NOT report same file")
	}

	tmpl2, err := NewTemplate([]serverInfo{socksInfo("proxy", "192.0.2.1")}, setting)
	if err != nil {
		t.Fatalf("NewTemplate separate: %v", err)
	}
	defer tmpl2.Close()
	foundSeparateWhitelist := false
	for _, r := range tmpl2.Routing.Rules {
		if r.RuleTag == "whitelist:geolocation-!cn" && slices.Equal(r.Domain, []string{"ext:LoyalsoldierSite.dat:geolocation-!cn"}) {
			foundSeparateWhitelist = true
		}
	}
	if !foundSeparateWhitelist {
		t.Fatalf("expected separate LoyalsoldierSite.dat to keep ext:LoyalsoldierSite.dat:geolocation-!cn")
	}
}
