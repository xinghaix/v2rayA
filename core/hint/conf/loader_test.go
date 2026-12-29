// SPDX-License-Identifier: MPL-2.0
package conf

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	multiobs "github.com/v2rayA/v2raya-core/hint/app/observatory/multiobservatory"
	hint_tunmips "github.com/v2rayA/v2raya-core/hint/proxy/tunmips"
	xray_proxyman "github.com/xtls/xray-core/app/proxyman"
	xray_router "github.com/xtls/xray-core/app/router"
	xray_core "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/confloader/external"
	xray_blackhole "github.com/xtls/xray-core/proxy/blackhole"
)

const tunMipsDoc = `{
  "inbounds": [
    {"port": 20170, "protocol": "socks", "listen": "127.0.0.1", "settings": {"udp": true}, "tag": "socks"},
    {
      "protocol": "tun-mips",
      "tag": "transparent",
      "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false},
      "settings": {
        "name": "tun0",
        "mtu": 1500,
        "address4": "10.0.85.2/30",
        "address6": "%s",
        "dnsTarget": "127.0.0.1:52353",
        "excludeProcesses": ["curl", "v2raya"],
        "selfPids": [4242]
      }
    }
  ],
  "outbounds": [
    {"protocol": "freedom", "tag": "direct"}
  ]
}`

func tunMipsJSON(address6 string) []byte {
	return []byte(strings.Replace(tunMipsDoc, "%s", address6, 1))
}

// loadBothWays runs the document through the file builder and the reader
// loader, the two production entry points, and checks they agree.
func loadBothWays(t *testing.T, raw []byte) *xray_core.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := buildConfigFromFiles([]*xray_core.ConfigSource{{Name: path, Format: "json"}})
	if err != nil {
		t.Fatalf("buildConfigFromFiles: %v", err)
	}
	fromReader, err := xray_core.LoadConfig("json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadConfig(reader): %v", err)
	}
	if len(fromFile.Inbound) != len(fromReader.Inbound) || len(fromFile.Outbound) != len(fromReader.Outbound) {
		t.Fatalf("file and reader paths disagree: %d/%d inbounds, %d/%d outbounds",
			len(fromFile.Inbound), len(fromReader.Inbound), len(fromFile.Outbound), len(fromReader.Outbound))
	}
	return fromFile
}

func findInbound(t *testing.T, cfg *xray_core.Config, tag string) *xray_core.InboundHandlerConfig {
	t.Helper()
	for _, ib := range cfg.Inbound {
		if ib.Tag == tag {
			return ib
		}
	}
	t.Fatalf("no inbound tagged %q among %d", tag, len(cfg.Inbound))
	return nil
}

func TestTunMipsInboundIsBuilt(t *testing.T) {
	for _, address6 := range []string{"fdfe:dcba:9876::2/126", ""} {
		t.Run("address6="+address6, func(t *testing.T) {
			cfg := loadBothWays(t, tunMipsJSON(address6))
			if len(cfg.Inbound) != 2 {
				t.Fatalf("%d inbounds, want the socks one and tun-mips", len(cfg.Inbound))
			}
			// The native inbound went through xray untouched.
			findInbound(t, cfg, "socks")

			ib := findInbound(t, cfg, "transparent")
			proxy, err := ib.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			tc, ok := proxy.(*hint_tunmips.Config)
			if !ok {
				t.Fatalf("proxy settings are %T", proxy)
			}
			if tc.Name != "tun0" || tc.Mtu != 1500 || tc.Address4 != "10.0.85.2/30" || tc.Address6 != address6 ||
				tc.DnsTarget != "127.0.0.1:52353" || len(tc.ExcludeProcesses) != 2 || len(tc.SelfPids) != 1 || tc.SelfPids[0] != 4242 {
				t.Fatalf("config %+v", tc)
			}

			receiver, err := ib.ReceiverSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			rc := receiver.(*xray_proxyman.ReceiverConfig)
			if rc.SniffingSettings == nil || !rc.SniffingSettings.Enabled || len(rc.SniffingSettings.DestinationOverride) != 3 {
				t.Fatalf("sniffing settings %+v", rc.SniffingSettings)
			}
			if rc.PortList != nil {
				t.Fatalf("tun-mips inbound must not listen, got ports %+v", rc.PortList)
			}
		})
	}
}

func TestWrongDirectionIsRejectedNotDropped(t *testing.T) {
	for _, tc := range []struct{ name, doc, want string }{
		{"tun-mips as outbound",
			`{"outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "tun-mips", "tag": "oops", "settings": {}}]}`,
			"not valid as outbound"},
		{"anytls as inbound",
			`{"inbounds": [{"protocol": "anytls", "tag": "oops", "settings": {}}]}`,
			"not valid as inbound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := stripCustom([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if _, err := xray_core.LoadConfig("json", strings.NewReader(tc.doc)); err == nil {
				t.Fatal("LoadConfig accepted a protocol in the wrong direction")
			}
		})
	}
}

func TestTunMipsMissingRequiredFieldFails(t *testing.T) {
	doc := strings.Replace(string(tunMipsJSON("")), `"address4": "10.0.85.2/30",`, "", 1)
	_, err := xray_core.LoadConfig("json", strings.NewReader(doc))
	if err == nil || !strings.Contains(err.Error(), "address4") {
		t.Fatalf("err = %v, want an address4 complaint", err)
	}
}

// An empty dnsTarget is the service's way of saying DNS interception is off:
// the inbound starts with no relay and port 53 is routed like any other
// traffic, so the document must load.
func TestTunMipsWithoutDnsTargetIsAccepted(t *testing.T) {
	doc := strings.Replace(string(tunMipsJSON("")), `"dnsTarget": "127.0.0.1:52353",`, `"dnsTarget": "",`, 1)
	cfg := loadBothWays(t, []byte(doc))
	ib := findInbound(t, cfg, "transparent")
	proxy, err := ib.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := proxy.(*hint_tunmips.Config)
	if !ok {
		t.Fatalf("proxy settings are %T", proxy)
	}
	if tc.DnsTarget != "" {
		t.Fatalf("dnsTarget = %q, want empty", tc.DnsTarget)
	}
	// A malformed target is still an error; only the empty one is opt-out.
	bad := strings.Replace(string(tunMipsJSON("")), `"dnsTarget": "127.0.0.1:52353"`, `"dnsTarget": "not-an-address"`, 1)
	if _, err := xray_core.LoadConfig("json", strings.NewReader(bad)); err == nil ||
		!strings.Contains(err.Error(), "dnsTarget") {
		t.Fatalf("err = %v, want a dnsTarget complaint", err)
	}
}

// TestDocumentWithoutCustomProtocolsIsUntouched is the behaviour-neutrality
// check for configurations the service generates today.
func TestDocumentWithoutCustomProtocolsIsUntouched(t *testing.T) {
	raw := []byte(`{"inbounds": [{"port": 20170, "protocol": "socks", "tag": "socks"}], "outbounds": [{"protocol": "freedom", "tag": "direct"}]}`)
	modified, custom, err := stripCustom(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(modified, raw) || !custom.empty() {
		t.Fatalf("document was rewritten: %s", modified)
	}
}

func outboundTagsOf(cfg *xray_core.Config) []string {
	tags := make([]string, 0, len(cfg.Outbound))
	for _, ob := range cfg.Outbound {
		tags = append(tags, ob.Tag)
	}
	return tags
}

func routerConfigOf(t *testing.T, cfg *xray_core.Config) *xray_router.Config {
	t.Helper()
	for _, app := range cfg.App {
		msg, err := app.GetInstance()
		if err != nil {
			continue
		}
		if rc, ok := msg.(*xray_router.Config); ok {
			return rc
		}
	}
	t.Fatal("router config not found")
	return nil
}

func multiObsConfigOf(t *testing.T, cfg *xray_core.Config) *multiobs.Config {
	t.Helper()
	for _, app := range cfg.App {
		msg, err := app.GetInstance()
		if err != nil {
			continue
		}
		if mo, ok := msg.(*multiobs.Config); ok {
			return mo
		}
	}
	t.Fatal("multiObservatory config not found")
	return nil
}

func TestLoaderSkipsInvalidBalancerOutboundsAndUpdatesFallbackAndObservatory(t *testing.T) {
	doc := `{
  "outbounds": [
    {
      "tag": "『bad-reality-ws』",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
    },
    {
      "tag": "『bad-reality-pbk』",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.5", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {
      "tag": "『good-socks』",
      "protocol": "socks",
      "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}
    },
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {
    "rules": [{"type": "field", "port": "0-65535", "balancerTag": "proxy"}],
    "balancers": [{
      "tag": "proxy",
      "selector": ["『bad-reality-ws』", "『bad-reality-pbk』", "『good-socks』"],
      "fallbackTag": "『bad-reality-ws』",
      "strategy": {"type": "leastping"}
    }]
  },
  "multiObservatory": {
    "observers": [{
      "tag": "proxy",
      "settings": {
        "subjectSelector": ["『bad-reality-ws』", "『bad-reality-pbk』", "『good-socks』"],
        "probeURL": "https://www.gstatic.com/generate_204",
        "probeInterval": "60s"
      }
    }]
  }
}`
	cfg := loadBothWays(t, []byte(doc))
	if got, want := outboundTagsOf(cfg), []string{"『good-socks』", "direct", "block"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("outbounds = %v, want %v", got, want)
	}
	rc := routerConfigOf(t, cfg)
	if len(rc.BalancingRule) != 1 {
		t.Fatalf("balancers = %d, want 1", len(rc.BalancingRule))
	}
	bal := rc.BalancingRule[0]
	if want := []string{"『good-socks』"}; !reflect.DeepEqual(bal.OutboundSelector, want) {
		t.Fatalf("balancer selector = %v, want %v", bal.OutboundSelector, want)
	}
	if bal.FallbackTag != "『good-socks』" {
		t.Fatalf("fallbackTag = %q, want 『good-socks』", bal.FallbackTag)
	}
	mo := multiObsConfigOf(t, cfg)
	if len(mo.Observers) != 1 || !reflect.DeepEqual(mo.Observers[0].SubjectSelector, []string{"『good-socks』"}) {
		t.Fatalf("multiObservatory = %+v", mo)
	}
}

func TestLoaderSkipsInvalidCustomOutboundAndPrefixSelectorFallback(t *testing.T) {
	doc := `{
  "outbounds": [
    {
      "tag": "node-bad-anytls",
      "protocol": "anytls",
      "settings": {"address": "1.2.3.4", "port": 443, "password": "pw"},
      "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {
      "tag": "node-good",
      "protocol": "socks",
      "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}
    },
    {"tag": "direct", "protocol": "freedom"}
  ],
  "routing": {
    "rules": [{"type": "field", "port": "0-65535", "balancerTag": "proxy"}],
    "balancers": [{
      "tag": "proxy",
      "selector": ["node-"],
      "fallbackTag": "node-bad-anytls",
      "strategy": {"type": "leastping"}
    }]
  }
}`
	cfg := loadBothWays(t, []byte(doc))
	if got, want := outboundTagsOf(cfg), []string{"node-good", "direct"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("outbounds = %v, want %v", got, want)
	}
	bal := routerConfigOf(t, cfg).BalancingRule[0]
	if want := []string{"node-"}; !reflect.DeepEqual(bal.OutboundSelector, want) {
		t.Fatalf("prefix selector was corrupted: %v", bal.OutboundSelector)
	}
	if bal.FallbackTag != "node-good" {
		t.Fatalf("fallbackTag = %q, want node-good", bal.FallbackTag)
	}
}

func TestLoaderStillRejectsStandaloneOrAllInvalidBalancer(t *testing.T) {
	cases := []struct {
		name string
		doc  string
	}{
		{
			name: "standalone direct-routed bad outbound",
			doc: `{
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {"tag": "direct", "protocol": "freedom"}
  ],
  "routing": {
    "rules": [{"type": "field", "port": "0-65535", "outboundTag": "proxy"}]
  }
}`,
		},
		{
			name: "balancer with zero valid members across whole config",
			doc: `{
  "outbounds": [
    {
      "tag": "『bad-1』",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {"tag": "direct", "protocol": "freedom"}
  ],
  "routing": {
    "rules": [{"type": "field", "port": "0-65535", "balancerTag": "proxy"}],
    "balancers": [{
      "tag": "proxy",
      "selector": ["『bad-1』"],
      "fallbackTag": "『bad-1』",
      "strategy": {"type": "leastping"}
    }]
  }
}`,
		},
		{
			name: "system outbound failure is always fatal",
			doc: `{
  "outbounds": [
    {"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}},
    {"tag": "direct", "protocol": "vless", "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]}, "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}}
  ]
}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := xray_core.LoadConfig("json", strings.NewReader(tc.doc)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoaderIsolatesDirectlyRoutedAndSecondaryAllBadGroupWithBlackhole(t *testing.T) {
	t.Run("batch latency probe keeps healthy outbounds and blackholes invalid one", func(t *testing.T) {
		doc := `{
  "inbounds": [
    {"port": 20001, "protocol": "socks", "listen": "127.0.0.1", "tag": "inbound20001"},
    {"port": 20002, "protocol": "socks", "listen": "127.0.0.1", "tag": "inbound20002"}
  ],
  "outbounds": [
    {
      "tag": "outbound20001",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {
      "tag": "outbound20002",
      "protocol": "socks",
      "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}
    }
  ],
  "routing": {
    "rules": [
      {"type": "field", "inboundTag": ["inbound20001"], "outboundTag": "outbound20001"},
      {"type": "field", "inboundTag": ["inbound20002"], "outboundTag": "outbound20002"}
    ]
  }
}`
		cfg := loadBothWays(t, []byte(doc))
		if got, want := outboundTagsOf(cfg), []string{"outbound20001", "outbound20002"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("outbounds = %v, want %v", got, want)
		}
		inst, err := cfg.Outbound[0].ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := inst.(*xray_blackhole.Config); !ok {
			t.Fatalf("outbound20001 proxy = %T, want *blackhole.Config", inst)
		}
	})

	t.Run("secondary all-bad balancer isolates to blackhole without breaking healthy group", func(t *testing.T) {
		doc := `{
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "socks",
      "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}
    },
    {
      "tag": "『jp-bad』",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {"tag": "direct", "protocol": "freedom"}
  ],
  "routing": {
    "rules": [
      {"type": "field", "domain": ["domain:jp.example"], "balancerTag": "jp"},
      {"type": "field", "port": "0-65535", "outboundTag": "proxy"}
    ],
    "balancers": [{
      "tag": "jp",
      "selector": ["『jp-bad』"],
      "fallbackTag": "『jp-bad』",
      "strategy": {"type": "leastping"}
    }]
  },
  "multiObservatory": {
    "observers": [{
      "tag": "jp",
      "settings": {
        "subjectSelector": ["『jp-bad』"],
        "probeURL": "https://www.gstatic.com/generate_204",
        "probeInterval": "60s"
      }
    }]
  }
}`
		cfg := loadBothWays(t, []byte(doc))
		if got, want := outboundTagsOf(cfg), []string{"proxy", "『jp-bad』", "direct"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("outbounds = %v, want %v", got, want)
		}
		inst, err := cfg.Outbound[1].ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := inst.(*xray_blackhole.Config); !ok {
			t.Fatalf("『jp-bad』 proxy = %T, want *blackhole.Config", inst)
		}
		bal := routerConfigOf(t, cfg).BalancingRule[0]
		if bal.Strategy != "random" {
			t.Fatalf("all-blackhole balancer strategy = %q, want random", bal.Strategy)
		}
		for _, app := range cfg.App {
			msg, err := app.GetInstance()
			if err == nil {
				if _, ok := msg.(*multiobs.Config); ok {
					t.Fatalf("expected empty multiObservatory not to be injected")
				}
			}
		}
	})
}

func TestLoaderParsesStickyPolicyAndPrunesDroppedTags(t *testing.T) {
	t.Run("preserves valid stickyPolicy fields on multiObservatory entry", func(t *testing.T) {
		doc := `{
  "outbounds": [
    {"tag": "『good-a』", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1081}]}},
    {"tag": "『good-b』", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1082}]}},
    {"tag": "direct", "protocol": "freedom"}
  ],
  "routing": {
    "rules": [{"type": "field", "port": "0-65535", "balancerTag": "proxy"}],
    "balancers": [{
      "tag": "proxy",
      "selector": ["『good-a』", "『good-b』"],
      "fallbackTag": "『good-a』",
      "strategy": {"type": "leastping"}
    }]
  },
  "multiObservatory": {
    "observers": [{
      "tag": "proxy",
      "settings": {
        "subjectSelector": ["『good-a』", "『good-b』"],
        "probeURL": "https://www.gstatic.com/generate_204",
        "probeInterval": "60s"
      },
      "stickyPolicy": {
        "type": "stickyfailover",
        "preferredTag": "『good-b』",
        "initialStickyTag": "『good-a』",
        "consecutiveFailures": 4,
        "recoveryMode": "faster",
        "recoverySuccesses": 6,
        "recoveryMinDwellMinutes": 15,
        "recoveryAdvantageMs": 40
      }
    }]
  }
}`
		cfg := loadBothWays(t, []byte(doc))
		mo := multiObsConfigOf(t, cfg)
		if len(mo.Observers) != 1 {
			t.Fatalf("observers = %d, want 1", len(mo.Observers))
		}
		var pol multiobs.StickyPolicy
		if err := json.Unmarshal(mo.Observers[0].GetPolicyJson(), &pol); err != nil {
			t.Fatalf("unmarshal PolicyJson: %v", err)
		}
		if pol.Type != "stickyfailover" || pol.PreferredTag != "『good-b』" || pol.InitialStickyTag != "『good-a』" {
			t.Fatalf("unexpected stickyPolicy: %+v", pol)
		}
		if pol.ConsecutiveFailures != 4 || pol.RecoveryMode != "faster" || pol.RecoverySuccesses != 6 ||
			pol.RecoveryMinDwellMinutes == nil || *pol.RecoveryMinDwellMinutes != 15 || pol.RecoveryAdvantageMs != 40 {
			t.Fatalf("unexpected failover params: %+v", pol)
		}
	})

	t.Run("prunes dropped invalid outbound tags from preferredTag and initialStickyTag", func(t *testing.T) {
		doc := `{
  "outbounds": [
    {
      "tag": "『bad-reality』",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}]},
      "streamSettings": {"network": "ws", "security": "reality", "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": "short"}}
    },
    {"tag": "『good-a』", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1081}]}},
    {"tag": "『good-b』", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1082}]}},
    {"tag": "direct", "protocol": "freedom"}
  ],
  "routing": {
    "rules": [{"type": "field", "port": "0-65535", "balancerTag": "proxy"}],
    "balancers": [{
      "tag": "proxy",
      "selector": ["『bad-reality』", "『good-a』", "『good-b』"],
      "fallbackTag": "『bad-reality』",
      "strategy": {"type": "leastping"}
    }]
  },
  "multiObservatory": {
    "observers": [{
      "tag": "proxy",
      "settings": {
        "subjectSelector": ["『bad-reality』", "『good-a』", "『good-b』"],
        "probeURL": "https://www.gstatic.com/generate_204",
        "probeInterval": "60s"
      },
      "stickyPolicy": {
        "type": "stickyfailover",
        "preferredTag": "『bad-reality』",
        "initialStickyTag": "『bad-reality』",
        "consecutiveFailures": 3,
        "recoveryMode": "return"
      }
    }]
  }
}`
		cfg := loadBothWays(t, []byte(doc))
		mo := multiObsConfigOf(t, cfg)
		if len(mo.Observers) != 1 {
			t.Fatalf("observers = %d, want 1", len(mo.Observers))
		}
		if want := []string{"『good-a』", "『good-b』"}; !reflect.DeepEqual(mo.Observers[0].SubjectSelector, want) {
			t.Fatalf("subjectSelector = %v, want %v", mo.Observers[0].SubjectSelector, want)
		}
		var pol multiobs.StickyPolicy
		if err := json.Unmarshal(mo.Observers[0].GetPolicyJson(), &pol); err != nil {
			t.Fatalf("unmarshal PolicyJson: %v", err)
		}
		if pol.PreferredTag != "" {
			t.Fatalf("expected dropped preferredTag to be cleared, got %q", pol.PreferredTag)
		}
		if pol.InitialStickyTag != "" {
			t.Fatalf("expected dropped initialStickyTag to be cleared, got %q", pol.InitialStickyTag)
		}
	})
}

