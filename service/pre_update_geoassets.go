package main

import (
	"time"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset/dat"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

type geoAssetScheduleState struct {
	previous    configure.GeoAssetSource
	lastAttempt time.Time
	initialized bool
}

func runGeoAssetAutoUpdateOnce(kind string, src configure.GeoAssetSource) {
	version, err := dat.UpdateGeoAsset(kind, src.URL)
	if err != nil {
		log.Warn("[AutoUpdate] %s: %v (keeping existing file)", kind, err)
		return
	}
	log.Info("[AutoUpdate] %s updated to %s", kind, version)
}

func startGeoAssetsAutoUpdater() {
	go func() {
		kinds := []string{dat.GeoAssetGeoIP, dat.GeoAssetGeoSite}
		states := map[string]*geoAssetScheduleState{
			dat.GeoAssetGeoIP:   {},
			dat.GeoAssetGeoSite: {},
		}

		// Evaluate startup updates without blocking service boot.
		cfg := configure.GetGeoAssetsConfig()
		for _, kind := range kinds {
			src := sourceFromConfig(cfg, kind)
			st := states[kind]
			st.previous = src
			st.initialized = true

			switch src.AutoUpdate {
			case configure.GeoAssetAutoUpdateOnStart:
				st.lastAttempt = time.Now()
				runGeoAssetAutoUpdateOnce(kind, src)
			case configure.GeoAssetAutoUpdateAtIntervals:
				interval := configure.IntervalHours(src.IntervalHours)
				modTime, err := dat.GeoAssetModTime(kind)
				if err != nil || time.Since(modTime) >= interval {
					st.lastAttempt = time.Now()
					runGeoAssetAutoUpdateOnce(kind, src)
				} else {
					st.lastAttempt = modTime
				}
			}
		}

		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			cfg := configure.GetGeoAssetsConfig()
			for _, kind := range kinds {
				src := sourceFromConfig(cfg, kind)
				st := states[kind]
				if src.AutoUpdate != configure.GeoAssetAutoUpdateAtIntervals {
					st.previous = src
					continue
				}
				// Turning interval mode on or editing the URL from the UI
				// schedules the next automatic run from now rather than
				// downloading behind the user's back when they clicked Save.
				if st.previous.AutoUpdate != configure.GeoAssetAutoUpdateAtIntervals || st.previous.URL != src.URL {
					st.previous = src
					st.lastAttempt = time.Now()
					continue
				}
				st.previous = src
				if time.Since(st.lastAttempt) < configure.IntervalHours(src.IntervalHours) {
					continue
				}
				st.lastAttempt = time.Now()
				runGeoAssetAutoUpdateOnce(kind, src)
			}
		}
	}()
}

func sourceFromConfig(cfg configure.GeoAssetsConfig, kind string) configure.GeoAssetSource {
	if kind == dat.GeoAssetGeoIP {
		return cfg.GeoIP
	}
	return cfg.GeoSite
}
