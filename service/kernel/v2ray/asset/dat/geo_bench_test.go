package dat

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func BenchmarkValidateGeoIPAndGeoSiteFiles(b *testing.B) {
	dir := b.TempDir()
	geoipEntries := make([]*routercommon.GeoIP, 0, 50)
	for c := 0; c < 50; c++ {
		cidrs := make([]*routercommon.CIDR, 0, 400)
		for i := 0; i < 400; i++ {
			cidrs = append(cidrs, &routercommon.CIDR{
				Ip:     []byte{byte(c + 1), byte(i >> 8), byte(i), 0},
				Prefix: 24,
			})
		}
		geoipEntries = append(geoipEntries, &routercommon.GeoIP{
			CountryCode: fmt.Sprintf("C%02d", c),
			Cidr:        cidrs,
		})
	}
	geoipRaw, err := proto.Marshal(&routercommon.GeoIPList{Entry: geoipEntries})
	if err != nil {
		b.Fatal(err)
	}
	geoipPath := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(geoipPath, geoipRaw, 0644); err != nil {
		b.Fatal(err)
	}

	geositeEntries := make([]*routercommon.GeoSite, 0, 50)
	for c := 0; c < 50; c++ {
		doms := make([]*routercommon.Domain, 0, 500)
		for i := 0; i < 500; i++ {
			doms = append(doms, &routercommon.Domain{
				Type:  routercommon.Domain_RootDomain,
				Value: fmt.Sprintf("domain-%d-%d.example.com", c, i),
			})
		}
		geositeEntries = append(geositeEntries, &routercommon.GeoSite{
			CountryCode: fmt.Sprintf("S%02d", c),
			Domain:      doms,
		})
	}
	geositeRaw, err := proto.Marshal(&routercommon.GeoSiteList{Entry: geositeEntries})
	if err != nil {
		b.Fatal(err)
	}
	geositePath := filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(geositePath, geositeRaw, 0644); err != nil {
		b.Fatal(err)
	}

	b.Run("GeoIP_20kCIDRs", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := validateGeoIPFile(geoipPath); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("GeoSite_25kDomains", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := validateGeoSiteFile(geositePath); err != nil {
				b.Fatal(err)
			}
		}
	})
}
