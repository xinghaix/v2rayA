// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	stdnet "net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func firstSelfSocketInode(b *testing.B) uint32 {
	b.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		b.Skipf("no /proc/self/fd: %v", err)
	}
	for _, e := range entries {
		link, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		raw := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
		n, err := strconv.ParseUint(raw, 10, 32)
		if err == nil && n > 0 {
			return uint32(n)
		}
	}
	b.Fatal("no socket inode found in /proc/self/fd")
	return 0
}

func BenchmarkProcScanInodeNotExcluded(b *testing.B) {
	l, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	inode := firstSelfSocketInode(b)
	excl := newExclusion(nil, []uint32{uint32(os.Getpid()) + 999999})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if inodeExcluded(inode, excl.selfPids, excl.names) {
			b.Fatal("unexpected exclusion")
		}
	}
}

func BenchmarkClampUDPSizeNoEDNS(b *testing.B) {
	m := new(dns.Msg)
	m.SetQuestion("www.example.com.", dns.TypeA)
	raw, err := m.Pack()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := clampUDPSize(raw)
		if len(out) != len(raw) {
			b.Fatal("unexpected length change")
		}
	}
}

func BenchmarkClampUDPSizeEDNSWithinCap(b *testing.B) {
	m := new(dns.Msg)
	m.SetQuestion("www.example.com.", dns.TypeA)
	m.SetEdns0(1232, false)
	raw, err := m.Pack()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := clampUDPSize(raw)
		if len(out) != len(raw) {
			b.Fatal("unexpected length change")
		}
	}
}

func BenchmarkToDestinationIPv4(b *testing.B) {
	ap := netip.MustParseAddrPort("1.1.1.1:443")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d := toDestination(2, ap)
		if !d.Address.Family().IsIP() {
			b.Fatal("expected IP address")
		}
	}
}
