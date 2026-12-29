package v2ray

import (
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func TestGroupStrategiesUseNativeBalancer(t *testing.T) {
	name := configure.DefaultOutboundName
	previous := configure.GetOutboundSetting(name)
	t.Cleanup(func() { _ = configure.SetOutboundSetting(name, previous) })
	for _, strategy := range []configure.ObservatoryType{
		configure.LeastPing, configure.LeastLoad, configure.RoundRobin, configure.Random,
	} {
		t.Run(strategy.String(), func(t *testing.T) {
			setting := configure.DefaultOutboundSetting()
			setting.Type = strategy
			if err := configure.SetOutboundSetting(name, setting); err != nil {
				t.Fatal(err)
			}
			tmpl := NewEmptyTemplate(configure.GetSettingNotNil())
			t.Cleanup(func() { _ = tmpl.Close() })
			data := NewServerData([]serverInfo{
				{Info: &serverObj.SOCKS{Server: "127.0.0.1", Port: 1082, Protocol: "socks5", Name: "unrelated"}, OutboundName: "another-group"},
				{Info: &serverObj.SOCKS{Server: "127.0.0.1", Port: 1080, Protocol: "socks5", Name: "first"}, OutboundName: name},
				{Info: &serverObj.SOCKS{Server: "127.0.0.1", Port: 1081, Protocol: "socks5", Name: "second"}, OutboundName: name},
			})
			if _, _, err := tmpl.resolveOutbounds(data); err != nil {
				t.Fatal(err)
			}
			if _, err := tmpl.SetAPI(data); err != nil {
				t.Fatal(err)
			}
			if len(tmpl.Routing.Balancers) != 1 {
				t.Fatalf("balancers=%d, want 1", len(tmpl.Routing.Balancers))
			}
			balancer := tmpl.Routing.Balancers[0]
			if balancer.Tag != name || balancer.Strategy.Type != strategy.String() || balancer.FallbackTag != GroupWrapper("first") {
				t.Fatalf("unexpected balancer: %+v", balancer)
			}
			if tmpl.MultiObservatory == nil || len(tmpl.MultiObservatory.Observers) != 1 {
				t.Fatal("strategy with explicit fallback has no Xray observatory")
			}
			observer := tmpl.MultiObservatory.Observers[0]
			interval, err := time.ParseDuration(observer.Settings.ProbeInterval)
			wantInterval, _ := time.ParseDuration(setting.ProbeInterval)
			if observer.Tag != name || len(observer.Settings.SubjectSelector) != 2 ||
				observer.Settings.ProbeURL != setting.ProbeURL || err != nil || interval != wantInterval {
				t.Fatalf("unexpected observer: %+v", observer)
			}
		})
	}
}

func TestGroupFallbackUsesConnectionOrder(t *testing.T) {
	for _, order := range [][]string{{"first", "second"}, {"second", "first"}} {
		// Repeat because the group members are assembled from maps.
		for range 20 {
			tmpl := NewEmptyTemplate(configure.GetSettingNotNil())
			data := NewServerData([]serverInfo{
				socksInfo("unrelated", "other"),
				socksInfo("unrelated", order[1]),
				socksInfo("proxy", order[0]),
				socksInfo("proxy", order[1]),
			})
			if _, _, err := tmpl.resolveOutbounds(data); err != nil {
				t.Fatal(err)
			}
			if _, err := tmpl.SetAPI(data); err != nil {
				t.Fatal(err)
			}
			if len(tmpl.Routing.Balancers) != 2 {
				t.Fatalf("balancers %+v", tmpl.Routing.Balancers)
			}
			for _, balancer := range tmpl.Routing.Balancers {
				want := GroupWrapper("other")
				if balancer.Tag == "proxy" {
					want = GroupWrapper(order[0])
				}
				if balancer.FallbackTag != want {
					t.Fatalf("order %v: balancer %+v, want fallback %s", order, balancer, want)
				}
			}
			_ = tmpl.Close()
		}
	}
}

func TestStickyGroupStrategiesEmitNativeLeastPingAndStickyPolicy(t *testing.T) {
	name := configure.DefaultOutboundName
	previous := configure.GetOutboundSetting(name)
	previousSticky := configure.GetOutboundStickyNode(name)
	t.Cleanup(func() {
		_ = configure.SetOutboundSetting(name, previous)
		_ = configure.SetOutboundStickyNode(name, previousSticky)
	})

	first := &serverObj.SOCKS{Server: "127.0.0.1", Port: 1080, Protocol: "socks5", Name: "first"}
	second := &serverObj.SOCKS{Server: "127.0.0.1", Port: 1081, Protocol: "socks5", Name: "second"}
	secondLink := second.ExportToURL()

	t.Run("stickyleastping restores persisted sticky node and keeps native leastping balancer", func(t *testing.T) {
		zero := 0
		wins := 4
		setting := configure.DefaultOutboundSetting()
		setting.Type = configure.StickyLeastPing
		setting.StickyLeastPing = &configure.StickyLeastPingSetting{
			ToleranceMs:     &zero,
			ConsecutiveWins: &wins,
			MinDwellMinutes: &zero,
		}
		if err := configure.SetOutboundSetting(name, setting); err != nil {
			t.Fatal(err)
		}
		if err := configure.SetOutboundStickyNode(name, secondLink); err != nil {
			t.Fatal(err)
		}
		tmpl := NewEmptyTemplate(configure.GetSettingNotNil())
		t.Cleanup(func() { _ = tmpl.Close() })
		data := NewServerData([]serverInfo{
			{Info: first, OutboundName: name},
			{Info: second, OutboundName: name},
		})
		if _, _, err := tmpl.resolveOutbounds(data); err != nil {
			t.Fatal(err)
		}
		if _, err := tmpl.SetAPI(data); err != nil {
			t.Fatal(err)
		}
		tmpl.buildReqMeta()

		balancer := tmpl.Routing.Balancers[0]
		if balancer.Strategy.Type != "leastping" {
			t.Fatalf("native balancer strategy = %q, want leastping", balancer.Strategy.Type)
		}
		if balancer.FallbackTag != GroupWrapper("second") {
			t.Fatalf("cold-start fallback = %q, want persisted sticky %q", balancer.FallbackTag, GroupWrapper("second"))
		}
		obs := tmpl.MultiObservatory.Observers[0]
		if obs.StickyPolicy == nil || obs.StickyPolicy.Type != "stickyleastping" {
			t.Fatalf("missing sticky policy: %+v", obs)
		}
		if obs.StickyPolicy.InitialStickyTag != GroupWrapper("second") ||
			*obs.StickyPolicy.ToleranceMs != 0 ||
			obs.StickyPolicy.ConsecutiveWins != 4 ||
			*obs.StickyPolicy.MinDwellMinutes != 0 {
			t.Fatalf("unexpected sticky policy: %+v", obs.StickyPolicy)
		}
		if tmpl.ReqMeta.Balancers[name].Strategy != "stickyleastping" {
			t.Fatalf("ReqMeta strategy = %q, want stickyleastping", tmpl.ReqMeta.Balancers[name].Strategy)
		}
	})

	t.Run("stickyfailover manual preferred selects manual recovery and preferred cold-start fallback", func(t *testing.T) {
		fails := 2
		succ := 6
		dwell := 15
		adv := 40
		setting := configure.DefaultOutboundSetting()
		setting.Type = configure.StickyFailover
		setting.StickyFailover = &configure.StickyFailoverSetting{
			PreferredNode:       secondLink,
			ConsecutiveFailures: &fails,
			ManualRecovery: &configure.FailoverRecoverySetting{
				Mode:                 configure.FailoverRecoveryFaster,
				ConsecutiveSuccesses: &succ,
				MinDwellMinutes:      &dwell,
				LatencyAdvantageMs:   &adv,
			},
		}
		if err := configure.SetOutboundSetting(name, setting); err != nil {
			t.Fatal(err)
		}
		_ = configure.ClearOutboundStickyNode(name)
		tmpl := NewEmptyTemplate(configure.GetSettingNotNil())
		t.Cleanup(func() { _ = tmpl.Close() })
		data := NewServerData([]serverInfo{
			{Info: first, OutboundName: name},
			{Info: second, OutboundName: name},
		})
		if _, _, err := tmpl.resolveOutbounds(data); err != nil {
			t.Fatal(err)
		}
		if _, err := tmpl.SetAPI(data); err != nil {
			t.Fatal(err)
		}
		tmpl.buildReqMeta()

		balancer := tmpl.Routing.Balancers[0]
		if balancer.Strategy.Type != "leastping" || balancer.FallbackTag != GroupWrapper("second") {
			t.Fatalf("unexpected failover balancer: %+v", balancer)
		}
		sp := tmpl.MultiObservatory.Observers[0].StickyPolicy
		if sp == nil || sp.Type != "stickyfailover" || sp.PreferredTag != GroupWrapper("second") ||
			sp.ConsecutiveFailures != 2 || sp.RecoveryMode != "faster" ||
			sp.RecoverySuccesses != 6 || *sp.RecoveryMinDwellMinutes != 15 || sp.RecoveryAdvantageMs != 40 {
			t.Fatalf("unexpected failover stickyPolicy: %+v", sp)
		}
		if tmpl.ReqMeta.Balancers[name].Strategy != "stickyfailover" {
			t.Fatalf("ReqMeta strategy = %q, want stickyfailover", tmpl.ReqMeta.Balancers[name].Strategy)
		}
	})
}

