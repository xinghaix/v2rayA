package netTools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LanNeighbor represents a discovered device on a local LAN interface.
type LanNeighbor struct {
	IP       string `json:"ip"`
	IPv6     string `json:"ipv6,omitempty"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname,omitempty"`
	Iface    string `json:"iface,omitempty"`
	State    string `json:"state"`  // "reachable" | "stale" | "lease"
	Source   string `json:"source"` // "neighbor" | "lease" | "both"
}

type rawNeighbor struct {
	IP    netip.Addr
	MAC   string
	Iface string
	State string // "reachable" | "stale"
}

type rawDhcpLease struct {
	IP       netip.Addr
	MAC      string
	Hostname string
}

func isExcludedLanInterface(iface string) bool {
	name := strings.ToLower(strings.TrimSpace(iface))
	if name == "" || name == "lo" {
		return true
	}
	for _, prefix := range []string{
		"docker",
		"br-docker",
		"veth",
		"virbr",
		"podman",
		"cni",
		"flannel",
		"kube",
		"tailscale",
		"wg",
		"tun",
		"tap",
		"utun",
		"zt",
		"v2raya",
		"pppoe",
		"ppp",
		"wan",
		"wwan",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func normalizeUnicastMAC(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) != 17 {
		return "", false
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	allZero, allFF := true, true
	for _, b := range hw {
		if b != 0 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	if allZero || allFF || hw[0]&1 == 1 {
		return "", false
	}
	return strings.ToUpper(hw.String()), true
}

func normalizeNeighborIP(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if addr.Zone() != "" || !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return netip.Addr{}, false
	}
	return addr, true
}

// ParseIPNeighOutput parses `ip neigh show` output (IPv4 and IPv6), skipping
// FAILED/INCOMPLETE entries, excluded interfaces, link-local, and multicast entries.
func ParseIPNeighOutput(data []byte) []rawNeighbor {
	var out []rawNeighbor
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		ip, ok := normalizeNeighborIP(fields[0])
		if !ok {
			continue
		}
		var iface, macRaw, stateRaw string
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "dev":
				if i+1 < len(fields) {
					iface = fields[i+1]
					i++
				}
			case "lladdr":
				if i+1 < len(fields) {
					macRaw = fields[i+1]
					i++
				}
			}
		}
		stateRaw = strings.ToUpper(fields[len(fields)-1])
		if isExcludedLanInterface(iface) {
			continue
		}
		mac, ok := normalizeUnicastMAC(macRaw)
		if !ok {
			continue
		}
		var state string
		switch stateRaw {
		case "REACHABLE", "DELAY", "PROBE", "PERMANENT":
			state = "reachable"
		case "STALE":
			state = "stale"
		default:
			// Skip FAILED, INCOMPLETE, NOARP, NONE.
			continue
		}
		out = append(out, rawNeighbor{
			IP:    ip,
			MAC:   mac,
			Iface: iface,
			State: state,
		})
	}
	return out
}

// ParseProcNetARP parses Linux /proc/net/arp as a fallback when `ip` is absent.
func ParseProcNetARP(data []byte) []rawNeighbor {
	var out []rawNeighbor
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "IP address") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		// Flags column: 0x0 means incomplete.
		if fields[2] == "0x0" {
			continue
		}
		ip, ok := normalizeNeighborIP(fields[0])
		if !ok {
			continue
		}
		mac, ok := normalizeUnicastMAC(fields[3])
		if !ok {
			continue
		}
		iface := fields[5]
		if isExcludedLanInterface(iface) {
			continue
		}
		out = append(out, rawNeighbor{
			IP:    ip,
			MAC:   mac,
			Iface: iface,
			State: "stale",
		})
	}
	return out
}

// ParseDnsmasqLeases parses OpenWrt/dnsmasq lease files (`<expiry> <mac> <ip> <host> <cid>`).
func ParseDnsmasqLeases(data []byte, now time.Time) []rawDhcpLease {
	var out []rawDhcpLease
	nowUnix := now.Unix()
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		// expiry == 0 indicates a static/infinite lease in dnsmasq.
		if expiry > 0 && expiry < nowUnix {
			continue
		}
		mac, ok := normalizeUnicastMAC(fields[1])
		if !ok {
			continue
		}
		ip, ok := normalizeNeighborIP(fields[2])
		if !ok {
			continue
		}
		host := strings.TrimSpace(fields[3])
		if host == "*" || host == "?" {
			host = ""
		}
		out = append(out, rawDhcpLease{
			IP:       ip,
			MAC:      mac,
			Hostname: host,
		})
	}
	return out
}

// ParseProcNetRouteGateways returns default-route IPv4 gateway addresses from /proc/net/route.
func ParseProcNetRouteGateways(data []byte) map[netip.Addr]struct{} {
	gateways := make(map[netip.Addr]struct{})
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		if fields[1] != "00000000" || fields[7] != "00000000" || fields[2] == "00000000" {
			continue
		}
		v, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		gateways[netip.AddrFrom4(b)] = struct{}{}
	}
	return gateways
}

func stateRank(state string) int {
	switch state {
	case "reachable":
		return 0
	case "stale":
		return 1
	default:
		return 2
	}
}

func isIPv6ULA(addr netip.Addr) bool {
	if !addr.Is6() {
		return false
	}
	b := addr.As16()
	return b[0]&0xfe == 0xfc
}

// mergeLanNeighbors merges kernel neighbor records and DHCP leases by MAC,
// filtering out default-route gateway IPs and sorting deterministically.
func mergeLanNeighbors(neighbors []rawNeighbor, leases []rawDhcpLease, gateways map[netip.Addr]struct{}) []LanNeighbor {
	type accum struct {
		ipv4      netip.Addr
		ipv4Rank  int
		ipv6      netip.Addr
		ipv6Rank  int
		mac       string
		hostname  string
		iface     string
		state     string
		hasNeigh  bool
		hasLease  bool
	}
	byMAC := make(map[string]*accum)
	get := func(mac string) *accum {
		a, ok := byMAC[mac]
		if !ok {
			a = &accum{mac: mac, ipv4Rank: 99, ipv6Rank: 99, state: "lease"}
			byMAC[mac] = a
		}
		return a
	}

	for _, n := range neighbors {
		if _, isGW := gateways[n.IP]; isGW {
			continue
		}
		a := get(n.MAC)
		a.hasNeigh = true
		rank := stateRank(n.State)
		if rank < stateRank(a.state) {
			a.state = n.State
		}
		if a.iface == "" || (n.State == "reachable" && a.state == "reachable") {
			a.iface = n.Iface
		}
		if n.IP.Is4() {
			if !a.ipv4.IsValid() || rank < a.ipv4Rank {
				a.ipv4 = n.IP
				a.ipv4Rank = rank
			}
		} else if n.IP.Is6() {
			// Prefer global unicast over ULA, then better neighbor state.
			v6Rank := rank * 2
			if isIPv6ULA(n.IP) {
				v6Rank++
			}
			if !a.ipv6.IsValid() || v6Rank < a.ipv6Rank {
				a.ipv6 = n.IP
				a.ipv6Rank = v6Rank
			}
		}
	}

	for _, l := range leases {
		if _, isGW := gateways[l.IP]; isGW {
			continue
		}
		a := get(l.MAC)
		a.hasLease = true
		if a.hostname == "" && l.Hostname != "" {
			a.hostname = l.Hostname
		}
		if l.IP.Is4() && !a.ipv4.IsValid() {
			a.ipv4 = l.IP
			a.ipv4Rank = 2
		} else if l.IP.Is6() && !a.ipv6.IsValid() {
			a.ipv6 = l.IP
			a.ipv6Rank = 4
		}
	}

	result := make([]LanNeighbor, 0, len(byMAC))
	for _, a := range byMAC {
		var primaryIP, ipv6Str string
		if a.ipv4.IsValid() {
			primaryIP = a.ipv4.String()
			if a.ipv6.IsValid() {
				ipv6Str = a.ipv6.String()
			}
		} else if a.ipv6.IsValid() {
			primaryIP = a.ipv6.String()
			ipv6Str = primaryIP
		} else {
			continue
		}
		src := "neighbor"
		if a.hasNeigh && a.hasLease {
			src = "both"
		} else if a.hasLease {
			src = "lease"
		}
		result = append(result, LanNeighbor{
			IP:       primaryIP,
			IPv6:     ipv6Str,
			MAC:      a.mac,
			Hostname: a.hostname,
			Iface:    a.iface,
			State:    a.state,
			Source:   src,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		ri, rj := stateRank(result[i].State), stateRank(result[j].State)
		if ri != rj {
			return ri < rj
		}
		ai, erri := netip.ParseAddr(result[i].IP)
		aj, errj := netip.ParseAddr(result[j].IP)
		if erri == nil && errj == nil && ai != aj {
			return ai.Compare(aj) < 0
		}
		return result[i].MAC < result[j].MAC
	})
	return result
}

func cleanPTRHostname(raw string) string {
	h := strings.TrimSpace(strings.TrimSuffix(raw, "."))
	if h == "" {
		return ""
	}
	// Strip common router local suffixes (e.g. "Mi-11.lan", "MacBook.local") for readability.
	for _, suffix := range []string{".lan", ".local", ".home.arpa"} {
		if strings.HasSuffix(strings.ToLower(h), suffix) {
			h = h[:len(h)-len(suffix)]
			break
		}
	}
	return strings.TrimSpace(h)
}

func enrichNeighborHostnames(ctx context.Context, list []LanNeighbor, lookup func(context.Context, string) ([]string, error)) {
	if lookup == nil || len(list) == 0 {
		return
	}
	type ptrJob struct {
		idx int
		ip  string
	}
	var jobs []ptrJob
	for i := range list {
		if list[i].Hostname == "" && list[i].IP != "" {
			jobs = append(jobs, ptrJob{idx: i, ip: list[i].IP})
		}
	}
	if len(jobs) == 0 {
		return
	}

	type ptrResult struct {
		idx  int
		host string
	}
	const maxConcurrent = 8
	sem := make(chan struct{}, maxConcurrent)
	results := make(chan ptrResult, len(jobs))
	budgetCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()

	for _, job := range jobs {
		go func(j ptrJob) {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-budgetCtx.Done():
				results <- ptrResult{idx: j.idx}
				return
			}
			qCtx, qCancel := context.WithTimeout(budgetCtx, 200*time.Millisecond)
			defer qCancel()
			names, err := lookup(qCtx, j.ip)
			var host string
			if err == nil && len(names) > 0 {
				host = cleanPTRHostname(names[0])
			}
			results <- ptrResult{idx: j.idx, host: host}
		}(job)
	}

	for range jobs {
		select {
		case res := <-results:
			if res.host != "" {
				list[res.idx].Hostname = res.host
			}
		case <-budgetCtx.Done():
			return
		}
	}
}
