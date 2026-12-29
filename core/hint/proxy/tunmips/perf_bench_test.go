// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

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
