package netTools

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestParseAndMergeXiaomiRouterNeighborsAndLeases(t *testing.T) {
	// Modeled on real XiaoQiang router output (dual-stack br-lan, br-miot, br-docker, FAILED rows).
	neighText := `
192.168.2.112 dev br-lan lladdr 94:24:b8:3f:0e:f8 REACHABLE
192.168.2.96 dev br-lan FAILED
192.168.2.131 dev br-lan lladdr 6a:07:6a:3d:14:c6 STALE
2408:824e:148:1e00::131 dev br-lan lladdr 6a:07:6a:3d:14:c6 REACHABLE
fe80::6807:6aff:fe3d:14c6 dev br-lan lladdr 6a:07:6a:3d:14:c6 REACHABLE
192.168.32.20 dev br-miot lladdr 50:ec:50:90:3c:77 REACHABLE
172.17.0.2 dev br-docker lladdr 02:42:ac:11:00:02 REACHABLE
192.168.2.1 dev br-lan lladdr 58:ea:1f:79:0d:58 REACHABLE
100.64.0.1 dev pppoe-wan lladdr aa:bb:cc:dd:ee:01 REACHABLE
`
	leasesText := `
1798468005 1e:af:10:9f:3a:1c 192.168.2.111 * 01:1e:af:10:9f:3a:1c
1798464610 6a:07:6a:3d:14:c6 192.168.2.131 Watch 01:6a:07:6a:3d:14:c6
1798479009 2a:ed:c2:3b:6e:61 192.168.2.132 Mi-11 01:2a:ed:c2:3b:6e:61
1000000000 42:2c:9b:d2:b2:19 192.168.2.61 ExpiredPhone 01:42:2c:9b:d2:b2:19
0 dc:ed:83:ac:96:40 192.168.2.55 StaticNAS 01:dc:ed:83:ac:96:40
`
	// Encode 192.168.2.1 as default gateway in native endian matching /proc/net/route.
	gwBytes := [4]byte{192, 168, 2, 1}
	gwHex := fmt.Sprintf("%08X", binary.NativeEndian.Uint32(gwBytes[:]))
	routeText := fmt.Sprintf("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nbr-lan\t00000000\t%s\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", gwHex)

	now := time.Unix(1798400000, 0)
	neighbors := ParseIPNeighOutput([]byte(neighText))
	leases := ParseDnsmasqLeases([]byte(leasesText), now)
	gateways := ParseProcNetRouteGateways([]byte(routeText))

	if _, ok := gateways[netip.MustParseAddr("192.168.2.1")]; !ok {
		t.Fatalf("expected 192.168.2.1 in parsed gateways: %+v", gateways)
	}

	merged := mergeLanNeighbors(neighbors, leases, gateways)

	// Expected devices (excluding FAILED, link-local, br-docker, pppoe-wan, default gw 192.168.2.1, expired lease):
	// reachable: 192.168.2.112, 192.168.2.131 (Watch, merged with IPv6 REACHABLE), 192.168.32.20 (br-miot)
	// lease:     192.168.2.55 (StaticNAS), 192.168.2.111 (* -> ""), 192.168.2.132 (Mi-11)
	if len(merged) != 6 {
		t.Fatalf("merged len = %d, want 6: %+v", len(merged), merged)
	}

	// Verify ordering: reachable first (sorted by IP), then lease (sorted by IP).
	wantOrder := []struct {
		ip       string
		ipv6     string
		mac      string
		hostname string
		state    string
		source   string
	}{
		{"192.168.2.112", "", "94:24:B8:3F:0E:F8", "", "reachable", "neighbor"},
		{"192.168.2.131", "2408:824e:148:1e00::131", "6A:07:6A:3D:14:C6", "Watch", "reachable", "both"},
		{"192.168.32.20", "", "50:EC:50:90:3C:77", "", "reachable", "neighbor"},
		{"192.168.2.55", "", "DC:ED:83:AC:96:40", "StaticNAS", "lease", "lease"},
		{"192.168.2.111", "", "1E:AF:10:9F:3A:1C", "", "lease", "lease"},
		{"192.168.2.132", "", "2A:ED:C2:3B:6E:61", "Mi-11", "lease", "lease"},
	}
	for i, w := range wantOrder {
		got := merged[i]
		if got.IP != w.ip || got.IPv6 != w.ipv6 || got.MAC != w.mac || got.Hostname != w.hostname || got.State != w.state || got.Source != w.source {
			t.Fatalf("merged[%d] = %+v, want %+v", i, got, w)
		}
	}

	// Verify PTR enrichment fills unnamed hosts and strips ".lan" while leaving existing names intact.
	enrichNeighborHostnames(context.Background(), merged, func(_ context.Context, ip string) ([]string, error) {
		switch ip {
		case "192.168.2.112":
			return []string{"MacBook-Pro.lan."}, nil
		case "192.168.2.131":
			return []string{"ShouldNotOverwrite.lan."}, nil
		}
		return nil, nil
	})
	if merged[0].Hostname != "MacBook-Pro" {
		t.Fatalf("PTR enriched hostname = %q, want MacBook-Pro", merged[0].Hostname)
	}
	if merged[1].Hostname != "Watch" {
		t.Fatalf("existing lease hostname overwritten: %q", merged[1].Hostname)
	}
}

func TestParseProcNetARPFallback(t *testing.T) {
	arp := `IP address       HW type     Flags       HW address            Mask     Device
192.168.2.10     0x1         0x2         a4:83:e7:2b:91:04     *        br-lan
192.168.2.11     0x1         0x0         00:00:00:00:00:00     *        br-lan
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        br-docker
`
	got := ParseProcNetARP([]byte(arp))
	if len(got) != 1 || got[0].IP.String() != "192.168.2.10" || got[0].MAC != "A4:83:E7:2B:91:04" || got[0].Iface != "br-lan" {
		t.Fatalf("ParseProcNetARP = %+v", got)
	}
}
