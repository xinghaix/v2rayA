package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset/dat"
)

func TestRoutingAAutoUpdaterIdleZeroPollsAndWake(t *testing.T) {
	var mu sync.Mutex
	current := configure.RoutingASource{IntervalHours: 24}
	var reads atomic.Int32
	var updates atomic.Int32
	wakeCh := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runRoutingAAutoUpdater(ctx, routingAUpdaterOptions{
			initialDelay: 25 * time.Millisecond,
			now:          time.Now,
			getSource: func() configure.RoutingASource {
				reads.Add(1)
				mu.Lock()
				defer mu.Unlock()
				return current
			},
			wakeCh: wakeCh,
			updateFn: func() error {
				updates.Add(1)
				return nil
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Wait past initial startup; with empty URL it should read once and never poll again.
	time.Sleep(100 * time.Millisecond)
	if got := reads.Load(); got != 1 {
		t.Fatalf("idle RoutingA reads = %d, want 1", got)
	}
	if got := updates.Load(); got != 0 {
		t.Fatalf("idle RoutingA updates = %d, want 0", got)
	}

	// Enabling a URL wakes the scheduler once and schedules from now (no immediate redundant fetch).
	mu.Lock()
	current = configure.RoutingASource{URL: "https://example.com/rules.txt", IntervalHours: 24}
	mu.Unlock()
	wakeCh <- struct{}{}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && reads.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("after wake RoutingA reads = %d, want 2", got)
	}
	time.Sleep(60 * time.Millisecond)
	if got := updates.Load(); got != 0 {
		t.Fatalf("unexpected immediate RoutingA fetch after URL save: %d", got)
	}

	// Clearing URL disarms the timer cleanly.
	mu.Lock()
	current = configure.RoutingASource{URL: "", IntervalHours: 24}
	mu.Unlock()
	wakeCh <- struct{}{}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && reads.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	if got := reads.Load(); got != 3 {
		t.Fatalf("after clear RoutingA reads = %d, want 3", got)
	}
}

func TestRoutingAAutoUpdaterBootFetchWhenConfigured(t *testing.T) {
	var updates atomic.Int32
	updatedCh := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runRoutingAAutoUpdater(ctx, routingAUpdaterOptions{
			initialDelay: 20 * time.Millisecond,
			now:          time.Now,
			getSource: func() configure.RoutingASource {
				return configure.RoutingASource{URL: "https://example.com/rules.txt", IntervalHours: 24}
			},
			wakeCh: make(chan struct{}, 1),
			updateFn: func() error {
				updates.Add(1)
				select {
				case updatedCh <- struct{}{}:
				default:
				}
				return nil
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	select {
	case <-updatedCh:
	case <-time.After(time.Second):
		t.Fatal("expected boot RoutingA update after initialDelay")
	}
	if got := updates.Load(); got != 1 {
		t.Fatalf("boot RoutingA updates = %d, want 1", got)
	}
}

func TestGeoAssetsAutoUpdaterIdleZeroPollsAndWake(t *testing.T) {
	var mu sync.Mutex
	cfg := configure.GeoAssetsConfig{
		GeoIP:   configure.GeoAssetSource{AutoUpdate: configure.GeoAssetAutoUpdateOff, IntervalHours: 24},
		GeoSite: configure.GeoAssetSource{AutoUpdate: configure.GeoAssetAutoUpdateOff, IntervalHours: 24},
	}
	var reads atomic.Int32
	var updates atomic.Int32
	wakeCh := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runGeoAssetsAutoUpdater(ctx, geoAssetsUpdaterOptions{
			now: time.Now,
			getConfig: func() configure.GeoAssetsConfig {
				reads.Add(1)
				mu.Lock()
				defer mu.Unlock()
				return cfg
			},
			wakeCh: wakeCh,
			modTimeFn: func(string) (time.Time, error) {
				return time.Now(), nil
			},
			updateFn: func(string, configure.GeoAssetSource) {
				updates.Add(1)
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	time.Sleep(100 * time.Millisecond)
	if got := reads.Load(); got != 1 {
		t.Fatalf("idle GeoAssets reads = %d, want 1", got)
	}
	if got := updates.Load(); got != 0 {
		t.Fatalf("idle GeoAssets updates = %d, want 0", got)
	}

	// Enabling interval mode schedules from now without downloading immediately on Save.
	mu.Lock()
	cfg.GeoIP = configure.GeoAssetSource{
		URL:           "https://example.com/geoip.dat",
		AutoUpdate:    configure.GeoAssetAutoUpdateAtIntervals,
		IntervalHours: 24,
	}
	mu.Unlock()
	wakeCh <- struct{}{}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && reads.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("after wake GeoAssets reads = %d, want 2", got)
	}
	time.Sleep(60 * time.Millisecond)
	if got := updates.Load(); got != 0 {
		t.Fatalf("enabling interval mode must not download immediately on Save; got %d updates", got)
	}

	// Editing URL while in interval mode also reschedules from now without immediate download.
	mu.Lock()
	cfg.GeoIP.URL = "https://example.com/geoip-v2.dat"
	mu.Unlock()
	wakeCh <- struct{}{}

	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && reads.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	if got := reads.Load(); got != 3 {
		t.Fatalf("after URL edit GeoAssets reads = %d, want 3", got)
	}
	time.Sleep(60 * time.Millisecond)
	if got := updates.Load(); got != 0 {
		t.Fatalf("editing URL must not download immediately on Save; got %d updates", got)
	}
}

func TestGeoAssetsAutoUpdaterBootAndDueInterval(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	cfg := configure.GeoAssetsConfig{
		GeoIP:   configure.GeoAssetSource{AutoUpdate: configure.GeoAssetAutoUpdateOnStart, IntervalHours: 24},
		GeoSite: configure.GeoAssetSource{AutoUpdate: configure.GeoAssetAutoUpdateAtIntervals, IntervalHours: 1},
	}
	updated := make(chan string, 4)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runGeoAssetsAutoUpdater(ctx, geoAssetsUpdaterOptions{
			now:       getNow,
			getConfig: func() configure.GeoAssetsConfig { return cfg },
			wakeCh:    make(chan struct{}, 1),
			modTimeFn: func(kind string) (time.Time, error) {
				// GeoSite is 2 hours old (> 1h interval) so boot should update it immediately.
				return getNow().Add(-2 * time.Hour), nil
			},
			updateFn: func(kind string, _ configure.GeoAssetSource) {
				updated <- kind
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	seen := map[string]int{}
	for i := 0; i < 2; i++ {
		select {
		case kind := <-updated:
			seen[kind]++
		case <-time.After(time.Second):
			t.Fatalf("expected 2 boot updates, got %+v", seen)
		}
	}
	if seen[dat.GeoAssetGeoIP] != 1 || seen[dat.GeoAssetGeoSite] != 1 {
		t.Fatalf("boot updates = %+v, want geoip=1 geosite=1", seen)
	}
}

func TestConfigureWakeChannelsFireOnPersist(t *testing.T) {
	origConfig := conf.GetEnvironmentConfig().Config
	t.Cleanup(func() {
		_ = db.Close()
		conf.GetEnvironmentConfig().Config = origConfig
	})
	_ = db.Close()
	conf.GetEnvironmentConfig().Config = t.TempDir()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open() failed: %v", err)
	}

	// Drain any pending signals from earlier tests in the same binary.
	select {
	case <-configure.RoutingASourceWakeCh():
	default:
	}
	select {
	case <-configure.GeoAssetsConfigWakeCh():
	default:
	}

	if err := configure.SetRoutingASource(configure.RoutingASource{URL: "https://example.com/a.txt", IntervalHours: 12}); err != nil {
		t.Fatalf("SetRoutingASource failed: %v", err)
	}
	select {
	case <-configure.RoutingASourceWakeCh():
	case <-time.After(time.Second):
		t.Fatal("SetRoutingASource did not signal RoutingASourceWakeCh")
	}

	if err := configure.SetGeoAssetSource(dat.GeoAssetGeoIP, configure.GeoAssetSource{
		URL:           "https://example.com/geoip.dat",
		AutoUpdate:    configure.GeoAssetAutoUpdateAtIntervals,
		IntervalHours: 24,
	}); err != nil {
		t.Fatalf("SetGeoAssetSource failed: %v", err)
	}
	select {
	case <-configure.GeoAssetsConfigWakeCh():
	case <-time.After(time.Second):
		t.Fatal("SetGeoAssetSource did not signal GeoAssetsConfigWakeCh")
	}
}
