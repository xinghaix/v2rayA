package parseGeoIP

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func TestLookupCountriesSinglePassLPMAndFilters(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	lookupCacheMu.Lock()
	lookupCacheMeta = lookupFileMeta{}
	lookupCacheItems = make(map[netip.Addr]string)
	lookupCacheMu.Unlock()
	t.Cleanup(func() {
		lookupCacheMu.Lock()
		lookupCacheMeta = lookupFileMeta{}
		lookupCacheItems = make(map[netip.Addr]string)
		lookupCacheMu.Unlock()
	})

	writeGeoIP := func(entries []*GeoIP, stamp int64) {
		t.Helper()
		raw, err := proto.Marshal(&GeoIPList{Entry: entries})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "geoip.dat")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ts := time.Unix(stamp, 0)
		if err := os.Chtimes(path, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	writeGeoIP([]*GeoIP{
		{
			CountryCode: "PRIVATE",
			Cidr:        []*CIDR{{Ip: net.ParseIP("10.0.0.0").To4(), Prefix: 8}},
		},
		{
			CountryCode: "CLOUDFLARE",
			Cidr:        []*CIDR{{Ip: net.ParseIP("104.28.0.0").To4(), Prefix: 16}},
		},
		{
			CountryCode: "cn", // lowercase must normalize to CN
			Cidr: []*CIDR{
				{Ip: net.ParseIP("223.104.0.0").To4(), Prefix: 16},
				{Ip: net.ParseIP("2409:8a1e::"), Prefix: 32},
			},
		},
		{
			CountryCode: "US",
			Cidr: []*CIDR{
				{Ip: net.ParseIP("104.0.0.0").To4(), Prefix: 8},
				{Ip: net.ParseIP("45.76.0.0").To4(), Prefix: 16},
			},
		},
		{
			// More specific /24 under 45.76.0.0/16 must win via longest-prefix match.
			CountryCode: "JP",
			Cidr: []*CIDR{
				{Ip: net.ParseIP("45.76.211.0").To4(), Prefix: 24},
				{Ip: net.ParseIP("2400:6180::"), Prefix: 32},
			},
		},
	}, 100)

	cn4 := netip.MustParseAddr("223.104.68.142")
	cn6 := netip.MustParseAddr("2409:8a1e:6c32:1080::4f2a")
	jp4 := netip.MustParseAddr("45.76.211.88")
	jp6 := netip.MustParseAddr("2400:6180:0:d0::19b:d001")
	cf4 := netip.MustParseAddr("104.28.194.61")
	priv := netip.MustParseAddr("10.1.2.3")
	miss := netip.MustParseAddr("8.8.8.8")

	got, err := LookupCountries("geoip.dat", []netip.Addr{cn4, cn6, jp4, jp6, cf4, priv, miss})
	if err != nil {
		t.Fatalf("LookupCountries() error = %v", err)
	}
	want := map[netip.Addr]string{
		cn4: "CN",
		cn6: "CN",
		jp4: "JP",
		jp6: "JP",
		cf4: "US", // CLOUDFLARE pseudo-entry skipped; US /8 matches
	}
	for addr, wantCC := range want {
		if got[addr] != wantCC {
			t.Errorf("addr %s = %q, want %q", addr, got[addr], wantCC)
		}
	}
	if _, exists := got[priv]; exists {
		t.Errorf("PRIVATE pseudo-entry leaked: %q", got[priv])
	}
	if _, exists := got[miss]; exists {
		t.Errorf("unmatched IP returned %q", got[miss])
	}

	// Updating geoip.dat with a new modtime must invalidate the lookup cache.
	writeGeoIP([]*GeoIP{
		{
			CountryCode: "SG",
			Cidr:        []*CIDR{{Ip: net.ParseIP("45.76.211.0").To4(), Prefix: 24}},
		},
	}, 200)
	cc, err := LookupCountry("geoip.dat", jp4)
	if err != nil || cc != "SG" {
		t.Fatalf("after asset update LookupCountry(%s) = (%q, %v), want (SG, nil)", jp4, cc, err)
	}
}

func TestIsISO2CountryCode(t *testing.T) {
	for _, valid := range []string{"CN", "JP", "US", "HK", "TW", "SG", "DE"} {
		if !IsISO2CountryCode(valid) {
			t.Errorf("IsISO2CountryCode(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "C", "CN1", "PRIVATE", "CLOUDFLARE", "cn", "XX", "ZZ", "T1"} {
		if IsISO2CountryCode(invalid) {
			t.Errorf("IsISO2CountryCode(%q) = true, want false", invalid)
		}
	}
}
