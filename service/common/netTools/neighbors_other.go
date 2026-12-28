//go:build !linux

package netTools

import "context"

// DiscoverLanNeighbors returns an empty list on non-Linux hosts where
// iptables/nftables transparent proxy LAN client filtering is not active.
func DiscoverLanNeighbors(_ context.Context) ([]LanNeighbor, bool, error) {
	return []LanNeighbor{}, false, nil
}
