package parseGeoIP

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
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

func TestLookupCountriesStreamOutOfOrderAndMalformed(t *testing.T) {
	// Build a GeoIP entry with CIDR (field 2) encoded before country_code (field 1).
	var cidr []byte
	cidr = protowire.AppendTag(cidr, 1, protowire.BytesType)
	cidr = protowire.AppendBytes(cidr, net.ParseIP("198.51.100.0").To4())
	cidr = protowire.AppendTag(cidr, 2, protowire.VarintType)
	cidr = protowire.AppendVarint(cidr, 24)

	var entryDE []byte
	entryDE = protowire.AppendTag(entryDE, 2, protowire.BytesType)
	entryDE = protowire.AppendBytes(entryDE, cidr)
	entryDE = protowire.AppendTag(entryDE, 1, protowire.BytesType)
	entryDE = protowire.AppendString(entryDE, "de")

	var entryPrivate []byte
	entryPrivate = protowire.AppendTag(entryPrivate, 2, protowire.BytesType)
	entryPrivate = protowire.AppendBytes(entryPrivate, cidr)
	entryPrivate = protowire.AppendTag(entryPrivate, 1, protowire.BytesType)
	entryPrivate = protowire.AppendString(entryPrivate, "PRIVATE")

	var list []byte
	list = protowire.AppendTag(list, 1, protowire.BytesType)
	list = protowire.AppendBytes(list, entryPrivate)
	list = protowire.AppendTag(list, 1, protowire.BytesType)
	list = protowire.AppendBytes(list, entryDE)

	ip := netip.MustParseAddr("198.51.100.42")
	got, err := lookupCountriesInData(list, []netip.Addr{ip})
	if err != nil {
		t.Fatalf("lookupCountriesInData() error = %v", err)
	}
	if got[ip] != "DE" {
		t.Fatalf("out-of-order lookup = %q, want DE", got[ip])
	}

	// Truncated entry must be rejected even if country_code is non-ISO2 and skipped early.
	var truncated []byte
	truncated = protowire.AppendTag(truncated, 1, protowire.BytesType)
	truncated = protowire.AppendVarint(truncated, 100)
	truncated = protowire.AppendTag(truncated, 1, protowire.BytesType)
	truncated = protowire.AppendString(truncated, "PRIVATE")
	if _, err := lookupCountriesInData(truncated, []netip.Addr{ip}); err == nil {
		t.Fatal("expected error on truncated entry")
	}
}

func TestLookupCountriesStreamBoundedAllocations(t *testing.T) {
	// Construct a >1 MiB GeoIP stream with many CIDRs and verify streaming lookup
	// allocates a small constant amount instead of buffering the entire file.
	cidrs := make([]*CIDR, 0, 120000)
	for i := 0; i < 120000; i++ {
		cidrs = append(cidrs, &CIDR{
			Ip:     []byte{byte(1 + (i >> 16)), byte((i >> 8) & 0xff), byte(i & 0xff), 0},
			Prefix: 24,
		})
	}
	raw, err := proto.Marshal(&GeoIPList{Entry: []*GeoIP{
		{CountryCode: "PRIVATE", Cidr: cidrs[:20000]},
		{CountryCode: "US", Cidr: cidrs[20000:]},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 1<<20 {
		t.Fatalf("expected >=1 MiB fixture, got %d bytes", len(raw))
	}

	target := netip.MustParseAddr("2.10.20.5")
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := lookupCountriesInReader(bytes.NewReader(raw), []netip.Addr{target})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("lookupCountriesInReader() error = %v", err)
	}
	if got[target] != "US" {
		t.Fatalf("lookup = %q, want US", got[target])
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated > 256<<10 {
		t.Fatalf("streaming lookup allocated %d bytes for %d-byte asset (want <= 256 KiB)", allocated, len(raw))
	}

	// Skipping non-matching countries in parseGeoIPReader should also stay bounded.
	runtime.GC()
	runtime.ReadMemStats(&before)
	v4, v6, err := parseGeoIPReader(bytes.NewReader(raw), "ZZ_MISSING")
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("parseGeoIPReader() error = %v", err)
	}
	if len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("unexpected match for missing country: v4=%d v6=%d", len(v4), len(v6))
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 256<<10 {
		t.Fatalf("streaming parser allocated %d bytes skipping %d-byte asset (want <= 256 KiB)", alloc, len(raw))
	}
}
