//go:build linux

package netTools

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"time"
)

var defaultDhcpLeasePaths = []string{
	"/tmp/dhcp.leases",
	"/var/lib/misc/dnsmasq.leases",
	"/var/lib/dnsmasq/dnsmasq.leases",
}

// DiscoverLanNeighbors enumerates LAN devices from the Linux neighbor table
// (`ip neigh show`, falling back to `/proc/net/arp`), merges any readable
// dnsmasq DHCP leases, and performs a bounded reverse-DNS lookup for unnamed
// devices. Returns supported=true on Linux.
func DiscoverLanNeighbors(ctx context.Context) ([]LanNeighbor, bool, error) {
	var neighbors []rawNeighbor
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	out, err := exec.CommandContext(cmdCtx, "ip", "neigh", "show").Output()
	cancel()
	if err == nil && len(out) > 0 {
		neighbors = ParseIPNeighOutput(out)
	} else if arpData, arpErr := os.ReadFile("/proc/net/arp"); arpErr == nil {
		neighbors = ParseProcNetARP(arpData)
	}

	var gateways map[netip.Addr]struct{}
	if routeData, routeErr := os.ReadFile("/proc/net/route"); routeErr == nil {
		gateways = ParseProcNetRouteGateways(routeData)
	}

	now := time.Now()
	var leases []rawDhcpLease
	for _, p := range defaultDhcpLeasePaths {
		if data, readErr := os.ReadFile(p); readErr == nil && len(data) > 0 {
			leases = append(leases, ParseDnsmasqLeases(data, now)...)
		}
	}

	merged := mergeLanNeighbors(neighbors, leases, gateways)
	enrichNeighborHostnames(ctx, merged, net.DefaultResolver.LookupAddr)
	return merged, true, nil
}
