package configure

import (
	"fmt"
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func seedBenchDB(b *testing.B, numSubs, nodesPerSub int) {
	b.Helper()
	env := conf.GetEnvironmentConfig()
	old := env.Config
	env.Config = b.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		b.Fatalf("db.Open: %v", err)
	}
	b.Cleanup(func() {
		_ = db.Close()
		env.Config = old
	})

	subs := make([]*SubscriptionRaw, 0, numSubs)
	for s := 0; s < numSubs; s++ {
		servers := make([]ServerRaw, 0, nodesPerSub)
		for n := 0; n < nodesPerSub; n++ {
			link := fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@node-%d-%d.example.com:443?encryption=none&security=tls&sni=node-%d.example.com&type=ws&path=%%2Fws#Sub%d-Node%d", s, n, s, s, n)
			obj, err := serverObj.NewFromLink("vless", link)
			if err != nil {
				b.Fatalf("NewFromLink: %v", err)
			}
			servers = append(servers, ServerRaw{
				ServerObj: obj,
				Latency:   "42ms",
			})
		}
		subs = append(subs, &SubscriptionRaw{
			Remarks:    fmt.Sprintf("Sub-%d", s),
			Address:    fmt.Sprintf("https://sub%d.example.com/api", s),
			Status:     "2026-12-25 12:00:00",
			Servers:    servers,
			UpdateMode: "disabled",
			NodeDns:    "auto",
		})
	}
	if err := AppendSubscriptions(subs); err != nil {
		b.Fatalf("AppendSubscriptions: %v", err)
	}
}

func BenchmarkGetSubscriptions1000(b *testing.B) {
	seedBenchDB(b, 5, 200) // 1,000 nodes across 5 subscriptions
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		subs := GetSubscriptions()
		if len(subs) != 5 || len(subs[0].Servers) != 200 {
			b.Fatalf("unexpected count: %d", len(subs))
		}
	}
}

func BenchmarkLocateSingleNodeIn1000(b *testing.B) {
	seedBenchDB(b, 5, 200)
	ref := NodeRef{TYPE: SubscriptionServerType, Sub: 3, ID: 125, Outbound: "proxy"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sr, err := ref.LocateServerRaw()
		if err != nil || sr == nil {
			b.Fatalf("LocateServerRaw: %v", err)
		}
	}
}

func BenchmarkWhichesGetNonDuplicated500(b *testing.B) {
	seedBenchDB(b, 5, 200) // 1,000 nodes total
	touches := make([]*Which, 0, 500)
	for s := 0; s < 5; s++ {
		for n := 1; n <= 100; n++ {
			touches = append(touches, &Which{
				NodeRef: NodeRef{TYPE: SubscriptionServerType, Sub: s, ID: n, Outbound: "proxy"},
				Latency: "35ms",
			})
		}
	}
	ws := NewWhiches(touches)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := ws.GetNonDuplicated()
		if len(res) != 500 {
			b.Fatalf("unexpected len %d", len(res))
		}
	}
}

func BenchmarkSaveLatencies500(b *testing.B) {
	seedBenchDB(b, 5, 200) // 1,000 nodes total, updating 100 per sub = 500 latencies
	touches := make([]*Which, 0, 500)
	for s := 0; s < 5; s++ {
		for n := 1; n <= 100; n++ {
			touches = append(touches, &Which{
				NodeRef: NodeRef{TYPE: SubscriptionServerType, Sub: s, ID: n, Outbound: "proxy"},
				Latency: fmt.Sprintf("%dms", 20+n),
			})
		}
	}
	ws := NewWhiches(touches)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ws.SaveLatencies(); err != nil {
			b.Fatalf("SaveLatencies: %v", err)
		}
	}
}

func BenchmarkGetSettingNotNil(b *testing.B) {
	seedBenchDB(b, 1, 1)
	if err := SetSetting(NewSetting()); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := GetSettingNotNil()
		if s == nil {
			b.Fatal("nil setting")
		}
	}
}
