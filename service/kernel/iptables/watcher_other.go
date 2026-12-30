//go:build !linux

package iptables

import "time"

func (w *LocalIPWatcher) start(interval time.Duration) {
	w.startTickerLoop(interval)
}
