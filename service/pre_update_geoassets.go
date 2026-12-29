package main

import (
	"context"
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

type geoAssetsUpdaterOptions struct {
	now       func() time.Time
	getConfig func() configure.GeoAssetsConfig
	wakeCh    <-chan struct{}
	modTimeFn func(kind string) (time.Time, error)
	updateFn  func(kind string, src configure.GeoAssetSource)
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
	go runGeoAssetsAutoUpdater(context.Background(), geoAssetsUpdaterOptions{
		now:       time.Now,
		getConfig: configure.GetGeoAssetsConfig,
		wakeCh:    configure.GeoAssetsConfigWakeCh(),
		modTimeFn: dat.GeoAssetModTime,
		updateFn:  runGeoAssetAutoUpdateOnce,
	})
}

func runGeoAssetsAutoUpdater(ctx context.Context, opts geoAssetsUpdaterOptions) {
	if opts.now == nil {
		opts.now = time.Now
	}
	kinds := []string{dat.GeoAssetGeoIP, dat.GeoAssetGeoSite}
	states := map[string]*geoAssetScheduleState{
		dat.GeoAssetGeoIP:   {},
		dat.GeoAssetGeoSite: {},
	}

	// Evaluate startup updates without blocking service boot.
	cfg := opts.getConfig()
	for _, kind := range kinds {
		src := sourceFromConfig(cfg, kind)
		st := states[kind]
		st.previous = src
		st.initialized = true

		switch src.AutoUpdate {
		case configure.GeoAssetAutoUpdateOnStart:
			st.lastAttempt = opts.now()
			opts.updateFn(kind, src)
		case configure.GeoAssetAutoUpdateAtIntervals:
			interval := configure.IntervalHours(src.IntervalHours)
			modTime, err := opts.modTimeFn(kind)
			now := opts.now()
			if err != nil || now.Sub(modTime) >= interval {
				st.lastAttempt = now
				opts.updateFn(kind, src)
			} else {
				st.lastAttempt = modTime
			}
		}
	}

	reconcile := func(runDue bool) {
		cfg := opts.getConfig()
		now := opts.now()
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
				st.lastAttempt = now
				continue
			}
			st.previous = src
			if runDue && now.Sub(st.lastAttempt) >= configure.IntervalHours(src.IntervalHours) {
				st.lastAttempt = now
				opts.updateFn(kind, src)
			}
		}
	}

	nextDeadline := func() time.Time {
		var earliest time.Time
		for _, kind := range kinds {
			st := states[kind]
			if st.previous.AutoUpdate != configure.GeoAssetAutoUpdateAtIntervals {
				continue
			}
			due := st.lastAttempt.Add(configure.IntervalHours(st.previous.IntervalHours))
			if earliest.IsZero() || due.Before(earliest) {
				earliest = due
			}
		}
		return earliest
	}

	for {
		var timer *time.Timer
		var timerC <-chan time.Time
		if next := nextDeadline(); !next.IsZero() {
			delay := next.Sub(opts.now())
			if delay < 0 {
				delay = 0
			}
			timer = time.NewTimer(delay)
			timerC = timer.C
		}

		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-opts.wakeCh:
			if timer != nil {
				timer.Stop()
			}
			reconcile(false)
		case <-timerC:
			reconcile(true)
		}
	}
}

func sourceFromConfig(cfg configure.GeoAssetsConfig, kind string) configure.GeoAssetSource {
	if kind == dat.GeoAssetGeoIP {
		return cfg.GeoIP
	}
	return cfg.GeoSite
}
