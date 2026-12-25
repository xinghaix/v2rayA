package serverObj

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestCertPinAcrossAllSevenTLSProtocols(t *testing.T) {
	const autoPin = "06a0fc3bb0d0bf91433a3faceeee2a101f5c7061624599c12ae941e71c2a1243"
	const explicitPin = "1111111111111111111111111111111111111111111111111111111111111111"

	vmessJSON := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"vm1","add":"vm.example.com","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":0,"net":"ws","type":"none","host":"vm.example.com","path":"/ws","tls":"tls","sni":"m.ctrip.com","allowInsecure":1}`))
	vmessJSONSnake := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"vm2","add":"vm2.example.com","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":0,"net":"ws","type":"none","host":"vm2.example.com","path":"/ws","tls":"tls","sni":"m.ctrip.com","skip_cert_verify":"true"}`))
	vmessURIPayload := base64.StdEncoding.EncodeToString([]byte(`auto:b831381d-6324-4d53-ad4f-8cda48b30811@vm3.example.com:443`))
	vmessURI := "vmess://" + vmessURIPayload + "?remarks=vm3&obfs=websocket&obfsParam=vm3.example.com&path=/ws&tls=true&peer=m.ctrip.com&allowInsecure=1"

	cases := []struct {
		name        string
		scheme      string
		link        string
		wantNetwork string
		wantSNI     string
		wantObfs    string
		checkConfig func(t *testing.T, c Configuration, wantPin string)
	}{
		{
			name:        "trojan",
			scheme:      "trojan",
			link:        "trojan://pass123@tr.example.com:10151?sni=m.ctrip.com&allowInsecure=1#tr1",
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("trojan pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "vless-tls",
			scheme:      "vless",
			link:        "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vl.example.com:443?type=ws&security=tls&sni=m.ctrip.com&allowInsecure=1#vl1",
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("vless pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "vmess-tls",
			scheme:      "vmess",
			link:        "vmess://" + vmessJSON,
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("vmess pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "hysteria2",
			scheme:      "hysteria2",
			link:        "hysteria2://pw@hy.example.com:443?sni=m.ctrip.com&insecure=1&obfs=salamander&obfs-password=secretpw#hy1",
			wantNetwork: "quic",
			wantSNI:     "m.ctrip.com",
			wantObfs:    "salamander",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("hysteria2 pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "anytls",
			scheme:      "anytls",
			link:        "anytls://pw@any.example.com:443?sni=images.ctfassets.net&allowInsecure=1#any1",
			wantNetwork: "tcp",
			wantSNI:     "images.ctfassets.net",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				var m map[string]interface{}
				if err := json.Unmarshal(c.CoreOutbound.Settings.Inlined, &m); err != nil {
					t.Fatal(err)
				}
				if got, _ := m["pinned_peer_certificate_chain_sha256"].(string); got != wantPin {
					t.Fatalf("anytls pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "tuic",
			scheme:      "tuic",
			link:        "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pw@tuic.example.com:443?sni=m.ctrip.com&allowInsecure=1&alpn=h3#tuic1",
			wantNetwork: "quic",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				var m map[string]interface{}
				if err := json.Unmarshal(c.CoreOutbound.Settings.Inlined, &m); err != nil {
					t.Fatal(err)
				}
				if got, _ := m["pinned_peer_certificate_chain_sha256"].(string); got != wantPin {
					t.Fatalf("tuic pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "vmess-tls-snake",
			scheme:      "vmess",
			link:        "vmess://" + vmessJSONSnake,
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("vmess snake pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "vmess-tls-uri-peer",
			scheme:      "vmess",
			link:        vmessURI,
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("vmess uri pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "https-proxy",
			scheme:      "https-proxy",
			link:        "https-proxy://user:pass@hp.example.com:8443?sni=m.ctrip.com&allowInsecure=1#hp1",
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("https-proxy pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "ss-v2ray-plugin-tls",
			scheme:      "ss",
			link:        "ss://YWVzLTEyOC1nY206cGFzcw@ss1.example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dm.ctrip.com%3Bpath%3D%2Fws%3Bskip-cert-verify#ss1",
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("ss v2ray-plugin tls pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "ss-simple-obfs-tls",
			scheme:      "ss",
			link:        "ss://YWVzLTEyOC1nY206cGFzcw@ss2.example.com:443?plugin=simple-obfs%3Bobfs%3Dtls%3Bobfs-host%3Dm.ctrip.com%3BallowInsecure%3D1#ss2",
			wantNetwork: "tcp",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				if got := c.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantPin {
					t.Fatalf("ss simple-obfs tls pin = %q, want %q", got, wantPin)
				}
			},
		},
		{
			name:        "juicity",
			scheme:      "juicity",
			link:        "juicity://b831381d-6324-4d53-ad4f-8cda48b30811:pw@jc.example.com:443?sni=m.ctrip.com&allowInsecure=1#jc1",
			wantNetwork: "quic",
			wantSNI:     "m.ctrip.com",
			checkConfig: func(t *testing.T, c Configuration, wantPin string) {
				var m map[string]interface{}
				if err := json.Unmarshal(c.CoreOutbound.Settings.Inlined, &m); err != nil {
					t.Fatal(err)
				}
				if got, _ := m["pinned_certchain_sha256"].(string); got != wantPin {
					t.Fatalf("juicity pin = %q, want %q", got, wantPin)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := NewFromLink(tc.scheme, tc.link)
			if err != nil {
				t.Fatalf("NewFromLink: %v", err)
			}
			target, ok := ShouldAutoPin(obj)
			if !ok {
				t.Fatalf("ShouldAutoPin = false, want true")
			}
			if target.Network != tc.wantNetwork || target.ServerName != tc.wantSNI || target.Obfs != tc.wantObfs {
				t.Fatalf("target = %+v, want network=%s sni=%s obfs=%s", target, tc.wantNetwork, tc.wantSNI, tc.wantObfs)
			}
			// Round-trip ExportToURL preserves allowInsecure.
			relink := obj.ExportToURL()
			reparsed, err := NewFromLink(tc.scheme, relink)
			if err != nil {
				t.Fatalf("reparse ExportToURL %q: %v", relink, err)
			}
			if _, ok := ShouldAutoPin(reparsed); !ok {
				t.Fatalf("ShouldAutoPin lost after ExportToURL round-trip: %q", relink)
			}

			// Applying AutoPinnedCertSha256 via PriorInfo injects the pin cleanly.
			cfg, err := obj.Configuration(PriorInfo{Tag: "proxy", AutoPinnedCertSha256: autoPin})
			if err != nil {
				t.Fatalf("Configuration with autoPin: %v", err)
			}
			tc.checkConfig(t, cfg, autoPin)

			// Without AutoPinnedCertSha256, no pin is injected.
			cfgEmpty, err := obj.Configuration(PriorInfo{Tag: "proxy"})
			if err != nil {
				t.Fatalf("Configuration without autoPin: %v", err)
			}
			tc.checkConfig(t, cfgEmpty, "")
		})
	}

	// Explicit manual pin or verifyPeerCertByName takes precedence and disables auto-pin.
	pinnedTrojan, err := NewFromLink("trojan", "trojan://pw@tr.example.com:443?sni=m.ctrip.com&allowInsecure=1&pinnedPeerCertSha256="+explicitPin+"#tr-pin")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ShouldAutoPin(pinnedTrojan); ok {
		t.Fatalf("node with explicit pinnedPeerCertSha256 must not be auto-pinned")
	}
	cfgPinned, err := pinnedTrojan.Configuration(PriorInfo{Tag: "proxy", AutoPinnedCertSha256: autoPin})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfgPinned.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != explicitPin {
		t.Fatalf("explicit pin overridden: got %q, want %q", got, explicitPin)
	}

	// Unmarked nodes (no allowInsecure) must ignore AutoPinnedCertSha256.
	strictTrojan, err := NewFromLink("trojan", "trojan://pw@tr.example.com:443?sni=example.com#tr-strict")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ShouldAutoPin(strictTrojan); ok {
		t.Fatalf("node without allowInsecure must not auto-pin")
	}
	cfgStrict, err := strictTrojan.Configuration(PriorInfo{Tag: "proxy", AutoPinnedCertSha256: autoPin})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfgStrict.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != "" {
		t.Fatalf("strict node unexpectedly got auto pin %q", got)
	}
	if strings.Contains(strictTrojan.ExportToURL(), "allowInsecure") {
		t.Fatalf("strict node ExportToURL must not add allowInsecure: %q", strictTrojan.ExportToURL())
	}

	// VLESS REALITY must never be treated as TLS skip-cert-verify.
	realityNode, err := NewFromLink("vless", "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?type=tcp&security=reality&sni=cloudflare.com&pbk=key&allowInsecure=1#real")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ShouldAutoPin(realityNode); ok {
		t.Fatalf("VLESS REALITY must not auto-pin")
	}

	// Plain HTTP proxy and non-TLS Shadowsocks must never auto-pin.
	plainHTTP, err := NewFromLink("http-proxy", "http-proxy://example.com:8080#h1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ShouldAutoPin(plainHTTP); ok {
		t.Fatalf("plain http-proxy must not auto-pin")
	}
	plainSS, err := NewFromLink("ss", "ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com%3BallowInsecure%3D1#ss-http")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ShouldAutoPin(plainSS); ok {
		t.Fatalf("non-TLS shadowsocks must not auto-pin")
	}
}
