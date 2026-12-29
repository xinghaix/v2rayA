package iptables

import (
	"slices"
	"testing"
)

func TestLocalIPWatcherSteadyStateZeroAllocAndDiff(t *testing.T) {
	current := []string{"127.0.0.1/8", "192.168.1.1/24"}
	var added, removed []string
	w := &LocalIPWatcher{
		cidrPool:    make(map[string]struct{}),
		fetchCIDRs:  func() ([]string, error) { return current, nil },
		AddedFunc:   func(c string) { added = append(added, c) },
		RemovedFunc: func(c string) { removed = append(removed, c) },
	}

	w.SyncIP()
	if !slices.Equal(added, []string{"127.0.0.1/8", "192.168.1.1/24"}) || len(removed) != 0 {
		t.Fatalf("initial sync added=%v removed=%v", added, removed)
	}

	// Steady-state calls with unchanged CIDRs must allocate nothing and emit no callbacks.
	added, removed = nil, nil
	allocs := testing.AllocsPerRun(50, func() {
		w.SyncIP()
	})
	if allocs != 0 {
		t.Fatalf("steady-state SyncIP allocs = %v, want 0", allocs)
	}
	if len(added) != 0 || len(removed) != 0 {
		t.Fatalf("steady-state SyncIP triggered callbacks: added=%v removed=%v", added, removed)
	}

	// Adding and removing a CIDR must invoke the exact diff callbacks.
	current = []string{"127.0.0.1/8", "10.0.0.1/24"}
	w.SyncIP()
	if !slices.Equal(added, []string{"10.0.0.1/24"}) || !slices.Equal(removed, []string{"192.168.1.1/24"}) {
		t.Fatalf("diff sync added=%v removed=%v", added, removed)
	}
}
