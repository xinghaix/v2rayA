package service

import (
	"context"
	"fmt"
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func seedServiceBenchDB(b *testing.B, numSubs, nodesPerSub int) []serverObj.ServerObj {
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

	var firstSubNodes []serverObj.ServerObj
	subs := make([]*configure.SubscriptionRaw, 0, numSubs)
	for s := 0; s < numSubs; s++ {
		servers := make([]configure.ServerRaw, 0, nodesPerSub)
		for n := 0; n < nodesPerSub; n++ {
			link := fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@node-%d-%d.example.com:443?encryption=none&security=tls&sni=node-%d.example.com&type=ws&path=%%2Fws#Sub%d-Node%d", s, n, s, s, n)
			obj, err := serverObj.NewFromLink("vless", link)
			if err != nil {
				b.Fatalf("NewFromLink: %v", err)
			}
			if s == 0 {
				firstSubNodes = append(firstSubNodes, obj)
			}
			servers = append(servers, configure.ServerRaw{
				ServerObj: obj,
				Latency:   "38ms",
			})
		}
		subs = append(subs, &configure.SubscriptionRaw{
			Remarks:    fmt.Sprintf("Sub-%d", s),
			Address:    fmt.Sprintf("https://sub%d.example.com/api", s),
			Status:     "2026-12-25 12:00:00",
			Servers:    servers,
			UpdateMode: "disabled",
			NodeDns:    "auto",
		})
	}
	if err := configure.AppendSubscriptions(subs); err != nil {
		b.Fatalf("AppendSubscriptions: %v", err)
	}
	return firstSubNodes
}

func BenchmarkCertPinMonitorIdleBatch(b *testing.B) {
	seedServiceBenchDB(b, 5, 200) // 1,000 nodes
	oldRunning := certPinIsRunningFn
	certPinIsRunningFn = func() bool { return true }
	b.Cleanup(func() { certPinIsRunningFn = oldRunning })

	m := newCertPinMonitor()
	statuses := make([]v2ray.OutboundStatus, 0, 200)
	for i := 1; i <= 200; i++ {
		statuses = append(statuses, v2ray.OutboundStatus{
			Alive:       true,
			Delay:       45,
			LastTryTime: 1700000000,
			Which: &configure.Which{
				NodeRef: configure.NodeRef{
					TYPE:     configure.SubscriptionServerType,
					Sub:      0,
					ID:       i,
					Outbound: "proxy",
				},
			},
		})
	}

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.handleBatch(ctx, statuses)
	}
}

func BenchmarkStoreSubscriptionUpdate500Connected(b *testing.B) {
	nodes := seedServiceBenchDB(b, 2, 500) // 500 nodes in sub 0
	oldRunning := certPinIsRunningFn
	certPinIsRunningFn = func() bool { return false }
	b.Cleanup(func() { certPinIsRunningFn = oldRunning })

	refs := configure.NewNodeRefs(nil)
	for i := 1; i <= 500; i++ {
		refs.Add(configure.NodeRef{
			TYPE:     configure.SubscriptionServerType,
			Sub:      0,
			ID:       i,
			Outbound: "proxy",
		})
	}
	if err := configure.OverwriteConnects(refs); err != nil {
		b.Fatal(err)
	}
	oldSub := configure.GetSubscription(0)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := storeSubscriptionUpdate(0, oldSub, nodes, subscriptionMetadata{info: "ok"}, false); err != nil {
			b.Fatal(err)
		}
	}
}
