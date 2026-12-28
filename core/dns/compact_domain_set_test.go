package dns

import (
	"fmt"
	"strings"
	"testing"
)

func TestCompactDomainSetCorrectnessAndDeduplication(t *testing.T) {
	var m DomainGroupMatcher
	m.addExact("Exact.Example.COM.")
	m.addExact("exact.example.com") // duplicate
	m.addSuffix("BiliBili.com.")
	m.addSuffix("bilibili.com") // duplicate
	m.addSuffix(".SubOnly.Org.")
	m.addExactBytes([]byte("Bytes.Test."))
	m.addSuffixBytes([]byte(".BytesSub.Net"))
	m.seal()

	if m.count != 5 {
		t.Fatalf("expected 5 deduplicated entries, got %d", m.count)
	}

	cases := []struct {
		query string
		want  bool
	}{
		{"exact.example.com.", true},
		{"EXACT.EXAMPLE.COM", true},
		{"sub.exact.example.com.", false},
		{"bilibili.com.", true},
		{"api.live.bilibili.com.", true},
		{"notbilibili.com.", false},
		{"subonly.org.", false},
		{"a.subonly.org.", true},
		{"a.b.subonly.org.", true},
		{"bytes.test.", true},
		{"bytessub.net.", false},
		{"x.bytessub.net.", true},
		{"unrelated.xyz.", false},
	}
	for _, tc := range cases {
		got := m.Match(&DnsQuery{Name: tc.query, QType: TypeA})
		if got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.query, got, tc.want)
		}
	}
}

func TestCompactDomainSetLargeScaleMemoryAndZeroAlloc(t *testing.T) {
	const total = 108_000
	streamResolver := func(tag string, visit func(kind GeositeEntryKind, value []byte)) bool {
		if tag != "cn" {
			return false
		}
		var buf [64]byte
		for i := 0; i < total; i++ {
			b := fmt.Appendf(buf[:0], "site-%d.example.cn", i)
			visit(GeositeEntrySuffix, b)
		}
		visit(GeositeEntryExact, []byte("exact-hit.qq.com"))
		visit(GeositeEntryRegex, []byte(`^regex-\d+\.cn$`))
		return true
	}

	matchers, err := BuildMatchersWithStream(&DnsRule{
		ID:     "rule-cn",
		Domain: []string{"geosite:cn"},
	}, nil, streamResolver)
	if err != nil {
		t.Fatalf("BuildMatchersWithStream failed: %v", err)
	}
	if len(matchers) != 1 {
		t.Fatalf("expected 1 DomainGroupMatcher, got %d", len(matchers))
	}
	dgm, ok := matchers[0].(*DomainGroupMatcher)
	if !ok {
		t.Fatalf("expected *DomainGroupMatcher, got %T", matchers[0])
	}
	if dgm.suffix.len() != total {
		t.Fatalf("suffix count = %d, want %d", dgm.suffix.len(), total)
	}

	// Compact backing footprint (flat byte arena + uint64 table) must stay well
	// below 4 MiB for 108k suffixes (compared to ~7–9 MiB+ with map[string]struct{}).
	backingBytes := cap(dgm.suffix.arena) + cap(dgm.suffix.table)*8
	const maxAllowed = 4 << 20
	if backingBytes > maxAllowed {
		t.Fatalf("compactDomainSet backing footprint = %d bytes (> %d)", backingBytes, maxAllowed)
	}

	// Verify hits, misses, and zero allocations on lowercase queries.
	hitQuery := &DnsQuery{Name: "www.site-107999.example.cn.", QType: TypeA}
	missQuery := &DnsQuery{Name: "unknown." + strings.Repeat("a", 12) + ".org.", QType: TypeA}
	exactQuery := &DnsQuery{Name: "exact-hit.qq.com.", QType: TypeA}
	regexQuery := &DnsQuery{Name: "regex-42.cn.", QType: TypeA}

	if !dgm.Match(hitQuery) || !dgm.Match(exactQuery) || !dgm.Match(regexQuery) {
		t.Fatal("expected hit, exact, and regex queries to match")
	}
	if dgm.Match(missQuery) {
		t.Fatal("expected miss query not to match")
	}

	if allocs := testing.AllocsPerRun(1000, func() {
		if !dgm.Match(hitQuery) {
			t.Fatal("hit failed")
		}
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs/op on DomainGroupMatcher hit, got %.2f", allocs)
	}
	if allocs := testing.AllocsPerRun(1000, func() {
		if dgm.Match(missQuery) {
			t.Fatal("miss matched unexpectedly")
		}
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs/op on DomainGroupMatcher miss, got %.2f", allocs)
	}
}
