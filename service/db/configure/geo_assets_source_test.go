package configure

import (
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

func TestGeoAssetsConfigPersistence(t *testing.T) {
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

	initial := GetGeoAssetsConfig()
	if initial.GeoIP.AutoUpdate != GeoAssetAutoUpdateOff || initial.GeoIP.IntervalHours != 24 {
		t.Fatalf("unexpected initial geoip config: %+v", initial.GeoIP)
	}
	if initial.GeoSite.AutoUpdate != GeoAssetAutoUpdateOff || initial.GeoSite.IntervalHours != 24 {
		t.Fatalf("unexpected initial geosite config: %+v", initial.GeoSite)
	}

	geoipURL := "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"
	geositeURL := "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"

	if err := SetGeoAssetSource("geoip", GeoAssetSource{
		URL:           "  " + geoipURL + "  ",
		AutoUpdate:    GeoAssetAutoUpdateAtIntervals,
		IntervalHours: 12,
	}); err != nil {
		t.Fatalf("SetGeoAssetSource(geoip): %v", err)
	}
	if err := SetGeoAssetSource("geosite", GeoAssetSource{
		URL:           geositeURL,
		AutoUpdate:    GeoAssetAutoUpdateOnStart,
		IntervalHours: 24,
	}); err != nil {
		t.Fatalf("SetGeoAssetSource(geosite): %v", err)
	}

	got := GetGeoAssetsConfig()
	if got.GeoIP.URL != geoipURL || got.GeoIP.AutoUpdate != GeoAssetAutoUpdateAtIntervals || got.GeoIP.IntervalHours != 12 {
		t.Fatalf("geoip = %+v", got.GeoIP)
	}
	if got.GeoSite.URL != geositeURL || got.GeoSite.AutoUpdate != GeoAssetAutoUpdateOnStart {
		t.Fatalf("geosite = %+v", got.GeoSite)
	}
}

func TestValidateGeoAssetSource(t *testing.T) {
	if err := ValidateGeoAssetSource(GeoAssetSource{
		URL:           "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
		AutoUpdate:    GeoAssetAutoUpdateAtIntervals,
		IntervalHours: 24,
	}); err != nil {
		t.Fatalf("valid source rejected: %v", err)
	}

	badCases := []GeoAssetSource{
		{URL: "ftp://example.com/geoip.dat", AutoUpdate: GeoAssetAutoUpdateOff},
		{URL: "https://", AutoUpdate: GeoAssetAutoUpdateOff},
		{URL: "", AutoUpdate: "invalid_mode"},
		{URL: "", AutoUpdate: GeoAssetAutoUpdateAtIntervals, IntervalHours: 0},
		{URL: "", AutoUpdate: GeoAssetAutoUpdateAtIntervals, IntervalHours: 9000},
	}
	for _, tc := range badCases {
		if err := ValidateGeoAssetSource(tc); err == nil {
			t.Errorf("ValidateGeoAssetSource(%+v) = nil, want error", tc)
		}
	}
}
