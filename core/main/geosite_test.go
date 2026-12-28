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

	var exacts, suffixes, regexes []string
	handled := geositeStreamResolver("cn", func(kind dns.GeositeEntryKind, value []byte) {
		switch kind {
		case dns.GeositeEntryExact:
			exacts = append(exacts, string(value))
		case dns.GeositeEntrySuffix:
			suffixes = append(suffixes, string(value))
		case dns.GeositeEntryRegex:
			regexes = append(regexes, string(value))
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

	// Second lookup should hit the raw-frame cache and slice wrapper must agree.
	doms, suffs := geositeResolver("cn")
	if !reflect.DeepEqual(doms, []string{"exact.qq.com", `regexp:^cdn-\d+\.cn$`}) || !reflect.DeepEqual(suffs, []string{"baidu.com"}) {
		t.Fatalf("geositeResolver(cn) = (%v, %v)", doms, suffs)
	}

	// Missing tag must not panic or return entries.
	missDoms, missSuffs := geositeResolver("nonexistent-tag")
	if len(missDoms) != 0 || len(missSuffs) != 0 {
		t.Fatalf("unexpected entries for missing tag: (%v, %v)", missDoms, missSuffs)
	}
}
