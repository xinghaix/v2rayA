package main

import (
	"context"
	"errors"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset/dat"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"github.com/v2rayA/v2rayA/server/service"
)

func initUpdatingTicker() {
	conf.TickerUpdateGFWList = time.NewTicker(24 * time.Hour * 365 * 100)
	go func() {
		for range conf.TickerUpdateGFWList.C {
			version, err := dat.CheckAndUpdateGFWList(configure.GetGFWListCustomLink())
			switch {
			case errors.Is(err, dat.ErrGFWListUpToDate):
				log.Info("[AutoUpdate] GFWList is already at %v", version)
			case err != nil:
				log.Info("[AutoUpdate] GFWList: %v", err)
			}
		}
	}()
	go runRoutingAAutoUpdater(context.Background(), routingAUpdaterOptions{
		initialDelay: time.Minute,
		now:          time.Now,
		getSource:    configure.GetRoutingASource,
		wakeCh:       configure.RoutingASourceWakeCh(),
		updateFn:     service.UpdateRoutingAFromSource,
	})
	startGeoAssetsAutoUpdater()
}

type routingAUpdaterOptions struct {
	initialDelay time.Duration
	now          func() time.Time
	getSource    func() configure.RoutingASource
	wakeCh       <-chan struct{}
	updateFn     func() error
}

func runRoutingAAutoUpdater(ctx context.Context, opts routingAUpdaterOptions) {
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.initialDelay < 0 {
		opts.initialDelay = 0
	}
	previous := opts.getSource()
	var lastAttempt time.Time
	var nextRun time.Time
	if previous.URL != "" {
		nextRun = opts.now().Add(opts.initialDelay)
	}

	for {
		var timer *time.Timer
		var timerC <-chan time.Time
		if !nextRun.IsZero() {
			delay := nextRun.Sub(opts.now())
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
			source := opts.getSource()
			if source.URL == "" {
				previous = source
				lastAttempt = time.Time{}
				nextRun = time.Time{}
				continue
			}
			now := opts.now()
			if source.URL != previous.URL || previous.URL == "" || lastAttempt.IsZero() {
				lastAttempt = now
			}
			previous = source
			nextRun = lastAttempt.Add(configure.IntervalHours(source.IntervalHours))
		case <-timerC:
			source := opts.getSource()
			if source.URL == "" {
				previous = source
				lastAttempt = time.Time{}
				nextRun = time.Time{}
				continue
			}
			now := opts.now()
			previous = source
			lastAttempt = now
			if err := opts.updateFn(); err != nil {
				log.Warn("[AutoUpdate] RoutingA: %v", err)
			}
			nextRun = lastAttempt.Add(configure.IntervalHours(source.IntervalHours))
		}
	}
}

func checkUpdate() {
	setting := service.GetSetting()

	// initialize ticker
	initUpdatingTicker()

	// check for PAC file updates
	if setting.GFWListAutoUpdateMode == configure.AutoUpdate ||
		setting.GFWListAutoUpdateMode == configure.AutoUpdateAtIntervals ||
		setting.Transparent == configure.TransparentGfwlist {
		if setting.GFWListAutoUpdateMode == configure.AutoUpdateAtIntervals {
			conf.TickerUpdateGFWList.Reset(configure.IntervalHours(setting.GFWListAutoUpdateIntervalHour))
		}
		switch setting.RulePortMode {
		case configure.GfwlistMode:
			go func() {
				/* Update LoyalsoldierSite.dat */
				localGFWListVersion, err := dat.CheckAndUpdateGFWList(configure.GetGFWListCustomLink())
				if errors.Is(err, dat.ErrGFWListUpToDate) {
					log.Info("PAC file is already at %v", localGFWListVersion)
					return
				}
				if err != nil {
					log.Warn("Failed to update PAC file: %v", err.Error())
					return
				}
				log.Info("Complete updating PAC file. Localtime: %v", localGFWListVersion)
			}()
		case configure.CustomMode:
			// obsolete
		}
	}

	// check for server updates
	go func() {
		f := func() {
			if foundNew, remote, err := service.CheckUpdate(); err == nil {
				conf.FoundNew = foundNew
				conf.RemoteVersion = remote
			}
		}
		f()
		c := time.Tick(7 * 24 * time.Hour)
		for range c {
			f()
		}
	}()
}
