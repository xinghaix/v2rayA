package common

import (
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

const releaseIdleMemoryCooldown = 15 * time.Second

var (
	releaseIdleMemoryLastNs   atomic.Int64
	releaseIdleMemoryInFlight atomic.Bool

	gcModeMu         sync.Mutex
	startupGCPercent = detectStartupGCPercent()
)

func detectStartupGCPercent() int {
	prev := debug.SetGCPercent(-1)
	debug.SetGCPercent(prev)
	return prev
}

// StartupGCPercent returns the Go GC percentage inherited when the process
// started (100 by default, or whatever the user supplied via GOGC).
func StartupGCPercent() int {
	return startupGCPercent
}

// ApplyGCPercent updates the current process's Go GC target. When override is
// false, the startup GOGC is restored; when tightening GC below the previous
// target, an immediate background FreeOSMemory pass is scheduled so RSS drops
// without waiting for the scvg timer.
func ApplyGCPercent(gcPercent int, override bool) int {
	gcModeMu.Lock()
	target := startupGCPercent
	if override {
		target = gcPercent
	}
	prev := debug.SetGCPercent(target)
	gcModeMu.Unlock()
	if override && target > 0 && (prev < 0 || target < prev) {
		ReleaseIdleMemoryNow()
	}
	return target
}

// ReleaseIdleMemory schedules a rate-limited background GC + FreeOSMemory pass
// after transient control-plane allocation peaks (startup, transparent proxy
// geoip parsing, subscription refreshes) so unused heap pages return to the OS
// promptly without blocking callers or running in hot paths.
func ReleaseIdleMemory() {
	now := time.Now().UnixNano()
	last := releaseIdleMemoryLastNs.Load()
	if last != 0 && now-last < int64(releaseIdleMemoryCooldown) {
		return
	}
	if !releaseIdleMemoryInFlight.CompareAndSwap(false, true) {
		return
	}
	releaseIdleMemoryLastNs.Store(now)
	go func() {
		defer releaseIdleMemoryInFlight.Store(false)
		runtime.GC()
		debug.FreeOSMemory()
	}()
}

// ReleaseIdleMemoryNow immediately triggers GC and returns unused heap pages to
// the OS without waiting for the background cooldown (used after explicit
// memory-profile switches).
func ReleaseIdleMemoryNow() {
	if !releaseIdleMemoryInFlight.CompareAndSwap(false, true) {
		return
	}
	releaseIdleMemoryLastNs.Store(time.Now().UnixNano())
	go func() {
		defer releaseIdleMemoryInFlight.Store(false)
		runtime.GC()
		debug.FreeOSMemory()
	}()
}
