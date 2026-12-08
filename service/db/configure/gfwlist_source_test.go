package configure

import (
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

func TestGFWListCustomLinkPersistence(t *testing.T) {
	dir := t.TempDir()
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() {
		_ = db.Close()
		conf.SetConfig(prev)
	})
	cfg := prev
	cfg.Config = dir
	conf.SetConfig(cfg)
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}

	if got := GetGFWListCustomLink(); got != "" {
		t.Fatalf("initial link = %q, want empty", got)
	}

	want := "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
	if err := SetGFWListCustomLink("  " + want + "  "); err != nil {
		t.Fatalf("SetGFWListCustomLink: %v", err)
	}
	if got := GetGFWListCustomLink(); got != want {
		t.Fatalf("stored link = %q, want %q", got, want)
	}

	if err := SetGFWListCustomLink("   "); err != nil {
		t.Fatalf("clear link: %v", err)
	}
	if got := GetGFWListCustomLink(); got != "" {
		t.Fatalf("cleared link = %q, want empty", got)
	}
}

func TestValidateGFWListCustomLink(t *testing.T) {
	valid := []string{
		"",
		"   ",
		"https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
		"http://192.168.1.2:8080/geosite.dat",
	}
	for _, u := range valid {
		if err := ValidateGFWListCustomLink(u); err != nil {
			t.Errorf("ValidateGFWListCustomLink(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"ftp://example.com/geosite.dat",
		"https://",
		"not-a-url",
		"file:///etc/passwd",
	}
	for _, u := range invalid {
		if err := ValidateGFWListCustomLink(u); err == nil {
			t.Errorf("ValidateGFWListCustomLink(%q) = nil, want error", u)
		}
	}
}
