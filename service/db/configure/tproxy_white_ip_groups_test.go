package configure

import (
	"reflect"
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

func TestNormalizeAndPersistTproxyWhiteIpGroups(t *testing.T) {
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

	// Empty selection normalizes to explicit NONE sentinel so startup seeding does not re-add PRIVATE.
	got, err := NormalizeTproxyWhiteIpGroups(TproxyWhiteIpGroups{})
	if err != nil {
		t.Fatalf("Normalize empty: %v", err)
	}
	if !reflect.DeepEqual(got.CountryCodes, []string{TproxyWhiteIpNoneSentinel}) || len(got.CustomIps) != 0 {
		t.Fatalf("unexpected empty normalization: %+v", got)
	}

	// Mixed case, duplicates, NONE alongside real codes, unmasked CIDRs, and whitespace normalize cleanly.
	got, err = NormalizeTproxyWhiteIpGroups(TproxyWhiteIpGroups{
		CountryCodes: []string{" private ", "NONE", "cn", "PRIVATE", ""},
		CustomIps:    []string{" 172.30.1.5/16 ", "172.30.0.0/16", "10.0.0.1", "FD00:DEAD:BEEF::1/48", ""},
	})
	if err != nil {
		t.Fatalf("Normalize valid: %v", err)
	}
	wantCodes := []string{"PRIVATE", "CN"}
	wantIps := []string{"172.30.0.0/16", "10.0.0.1", "fd00:dead:beef::/48"}
	if !reflect.DeepEqual(got.CountryCodes, wantCodes) || !reflect.DeepEqual(got.CustomIps, wantIps) {
		t.Fatalf("got %+v, want codes=%v ips=%v", got, wantCodes, wantIps)
	}

	// Reject malformed country codes, wildcard /0 CIDRs, zoned IPv6, and shell metacharacters.
	badInputs := []TproxyWhiteIpGroups{
		{CountryCodes: []string{"CN; whoami"}},
		{CountryCodes: []string{"bad space"}},
		{CustomIps: []string{"0.0.0.0/0"}},
		{CustomIps: []string{"::/0"}},
		{CustomIps: []string{"fe80::1%eth0"}},
		{CustomIps: []string{"10.0.0.1; whoami"}},
		{CustomIps: []string{"not-an-ip"}},
	}
	for _, in := range badInputs {
		if _, err := NormalizeTproxyWhiteIpGroups(in); err == nil {
			t.Fatalf("expected error for invalid input %+v", in)
		}
	}

	if err := SetTproxyWhiteIpGroups([]string{"private", "cn"}, []string{"172.30.9.1/16"}); err != nil {
		t.Fatalf("SetTproxyWhiteIpGroups: %v", err)
	}
	stored := GetTproxyWhiteIpGroups()
	if !reflect.DeepEqual(stored.CountryCodes, []string{"PRIVATE", "CN"}) ||
		!reflect.DeepEqual(stored.CustomIps, []string{"172.30.0.0/16"}) {
		t.Fatalf("unexpected stored whitelist: %+v", stored)
	}
}
