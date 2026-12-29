package configure

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/v2rayA/v2rayA/db"
)

type GeoAssetAutoUpdateMode string

const (
	GeoAssetAutoUpdateOff         GeoAssetAutoUpdateMode = "none"
	GeoAssetAutoUpdateOnStart     GeoAssetAutoUpdateMode = "auto_update"
	GeoAssetAutoUpdateAtIntervals GeoAssetAutoUpdateMode = "auto_update_at_intervals"
)

type GeoAssetSource struct {
	URL           string                 `json:"url"`
	AutoUpdate    GeoAssetAutoUpdateMode `json:"autoUpdate"`
	IntervalHours int                    `json:"intervalHours"`
}

type GeoAssetsConfig struct {
	GeoIP   GeoAssetSource `json:"geoip"`
	GeoSite GeoAssetSource `json:"geosite"`
}

func normalizeGeoAssetSource(src GeoAssetSource) GeoAssetSource {
	src.URL = strings.TrimSpace(src.URL)
	if src.AutoUpdate == "" {
		src.AutoUpdate = GeoAssetAutoUpdateOff
	}
	if src.IntervalHours <= 0 {
		src.IntervalHours = 24
	}
	return src
}

func ValidateGeoAssetSource(src GeoAssetSource) error {
	rawURL := strings.TrimSpace(src.URL)
	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("custom download link must start with http:// or https://")
		}
	}
	switch src.AutoUpdate {
	case "", GeoAssetAutoUpdateOff, GeoAssetAutoUpdateOnStart:
	case GeoAssetAutoUpdateAtIntervals:
		if src.IntervalHours < 1 || src.IntervalHours > 8760 {
			return fmt.Errorf("auto-update interval must be between 1 and 8760 hours")
		}
	default:
		return fmt.Errorf("invalid auto-update mode %q", src.AutoUpdate)
	}
	return nil
}

func GetGeoAssetsConfig() (cfg GeoAssetsConfig) {
	_ = db.Get("system", "geoAssetsConfig", &cfg)
	cfg.GeoIP = normalizeGeoAssetSource(cfg.GeoIP)
	cfg.GeoSite = normalizeGeoAssetSource(cfg.GeoSite)
	return cfg
}

var geoAssetsConfigWake = make(chan struct{}, 1)

// GeoAssetsConfigWakeCh returns a notification channel signaled whenever
// SetGeoAssetsConfig persists a change.
func GeoAssetsConfigWakeCh() <-chan struct{} {
	return geoAssetsConfigWake
}

func notifyGeoAssetsConfigChanged() {
	select {
	case geoAssetsConfigWake <- struct{}{}:
	default:
	}
}

func SetGeoAssetsConfig(cfg GeoAssetsConfig) error {
	cfg.GeoIP = normalizeGeoAssetSource(cfg.GeoIP)
	cfg.GeoSite = normalizeGeoAssetSource(cfg.GeoSite)
	if err := db.Set("system", "geoAssetsConfig", cfg); err != nil {
		return err
	}
	notifyGeoAssetsConfigChanged()
	return nil
}

func GetGeoAssetSource(kind string) GeoAssetSource {
	cfg := GetGeoAssetsConfig()
	switch kind {
	case "geoip":
		return cfg.GeoIP
	case "geosite":
		return cfg.GeoSite
	default:
		return normalizeGeoAssetSource(GeoAssetSource{})
	}
}

func SetGeoAssetSource(kind string, src GeoAssetSource) error {
	if err := ValidateGeoAssetSource(src); err != nil {
		return err
	}
	cfg := GetGeoAssetsConfig()
	switch kind {
	case "geoip":
		cfg.GeoIP = normalizeGeoAssetSource(src)
	case "geosite":
		cfg.GeoSite = normalizeGeoAssetSource(src)
	default:
		return fmt.Errorf("unknown geo asset %q", kind)
	}
	return SetGeoAssetsConfig(cfg)
}
