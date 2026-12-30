//go:build linux

package iptables

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalIPWatcherNetlinkIdleZeroPollingAndFastClose(t *testing.T) {
	var calls atomic.Int32
	w := &LocalIPWatcher{
		done:     make(chan struct{}),
		cidrPool: make(map[string]struct{}),
		fetchCIDRs: func() ([]string, error) {
			calls.Add(1)
			return []string{"127.0.0.1/8"}, nil
		},
		AddedFunc:   func(string) {},
		RemovedFunc: func(string) {},
	}
	// Pass a tiny fallback interval; if netlink is active (standard Linux),
	// no periodic ticker runs and fetchCIDRs is only called once at startup.
	w.start(25 * time.Millisecond)

	startClose := time.Now()
	time.Sleep(120 * time.Millisecond)
	gotCalls := calls.Load()
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(startClose); elapsed > time.Second {
		t.Fatalf("Close took too long: %v", elapsed)
	}
	// If netlink socket opened successfully, w.ticker is nil and steady-state
	// polling count must remain 1.
	w.mu.Lock()
	usedTicker := w.ticker != nil
	w.mu.Unlock()
	if !usedTicker && gotCalls != 1 {
		t.Fatalf("netlink watcher polled %d times while idle, want 1 (initial sync only)", gotCalls)
	}
}

func TestIPv6CleanCommandsEmittedWhenBinaryAvailableEvenIfIPv6Disabled(t *testing.T) {
	prevCmd := commandAvailable
	commandAvailable = func(name string) bool {
		return name == "ip6tables" || prevCmd(name)
	}
	t.Cleanup(func() { commandAvailable = prevCmd })

	tproxyClean := (&legacyTproxy{}).GetCleanCommands().Cmds
	if !strings.Contains(tproxyClean, "ip6tables -w 2 -t mangle -X TP_PRE") || !strings.Contains(tproxyClean, "ip -6 rule del fwmark 0x40/0xc0 table 100") {
		t.Fatalf("legacyTproxy clean missing IPv6 teardown:\n%s", tproxyClean)
	}
	redirClean := (&legacyRedirect{}).GetCleanCommands().Cmds
	if !strings.Contains(redirClean, "ip6tables -w 2 -t nat -X TP_PRE") {
		t.Fatalf("legacyRedirect clean missing IPv6 teardown:\n%s", redirClean)
	}
	dropClean := DropSpoofing.GetCleanCommands().Cmds
	if !strings.Contains(dropClean, "ip6tables -w 2 -X DROP_SPOOFING") {
		t.Fatalf("dropSpoofing clean missing IPv6 teardown:\n%s", dropClean)
	}
	nftClean := (&nftTproxy{}).GetCleanCommands().Cmds
	if !strings.Contains(nftClean, "ip -6 rule del fwmark 0x40/0xc0 table 100") {
		t.Fatalf("nftTproxy clean missing IPv6 policy route teardown:\n%s", nftClean)
	}
}
