package iptables

import (
	"slices"
	"sync"
	"time"
)

// LocalIPWatcher invokes functions when interface IPs change
type LocalIPWatcher struct {
	ticker      *time.Ticker
	done        chan struct{}
	closeOnce   sync.Once
	stopHook    func()
	cidrPool    map[string]struct{}
	lastCIDRs   []string
	fetchCIDRs  func() ([]string, error)
	mu          sync.Mutex
	AddedFunc   func(cidr string)
	RemovedFunc func(cidr string)
	UpdateFunc  func(cidrs []string)
}

func NewLocalIPWatcher(interval time.Duration, AddedFunc func(cidr string), RemovedFunc func(cidr string)) *LocalIPWatcher {
	w := &LocalIPWatcher{
		done:        make(chan struct{}),
		cidrPool:    make(map[string]struct{}),
		fetchCIDRs:  GetLocalCIDR,
		AddedFunc:   AddedFunc,
		RemovedFunc: RemovedFunc,
	}
	w.start(interval)
	return w
}

func (w *LocalIPWatcher) startTickerLoop(interval time.Duration) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	w.mu.Lock()
	w.ticker = time.NewTicker(interval)
	ticker := w.ticker
	w.mu.Unlock()
	w.SyncIP()
	go func() {
		for {
			select {
			case <-w.done:
				return
			case <-ticker.C:
				w.SyncIP()
			}
		}
	}()
}

func (w *LocalIPWatcher) Close() error {
	w.closeOnce.Do(func() {
		if w.done != nil {
			close(w.done)
		}
		if w.stopHook != nil {
			w.stopHook()
		}
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	w.AddedFunc = func(cidr string) {}
	w.RemovedFunc = w.AddedFunc
	w.cidrPool = nil
	w.lastCIDRs = nil
	if w.ticker != nil {
		w.ticker.Stop()
	}
	return nil
}

func (w *LocalIPWatcher) SyncIP() {
	fetch := w.fetchCIDRs
	if fetch == nil {
		fetch = GetLocalCIDR
	}
	cidrs, err := fetch()
	if err != nil {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cidrPool != nil && len(w.lastCIDRs) > 0 && slices.Equal(cidrs, w.lastCIDRs) {
		return
	}
	m := make(map[string]struct{}, len(cidrs))
	for _, cidr := range cidrs {
		m[cidr] = struct{}{}
		if _, ok := w.cidrPool[cidr]; !ok {
			w.AddedFunc(cidr)
		}
	}
	for cidr := range w.cidrPool {
		if _, ok := m[cidr]; !ok {
			w.RemovedFunc(cidr)
		}
	}
	w.cidrPool = m
	w.lastCIDRs = cidrs
}
