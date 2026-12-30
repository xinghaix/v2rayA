package clash

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"gopkg.in/yaml.v3"
)

const clashSample = `
port: 7890
proxies:
  - {name: any1, server: a.example.com, port: 6792, type: anytls, client-fingerprint: chrome, alpn: [h2], password: pw1, sni: sni.example.com, skip-cert-verify: true, udp: true}
  - name: tr1
    type: trojan
    server: t.example.com
    port: 443
    password: pw2
    sni: t.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: h.example.com
  - {name: vl1, type: vless, server: v.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000001, network: tcp, tls: true, servername: v.example.com, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: {public-key: pbk, short-id: abcd, spider-x: /spider}}
  - {name: vm1, type: vmess, server: m.example.com, port: 80, uuid: 8f6d1a3b-0000-4000-8000-000000000002, alterId: 0, cipher: auto, client-fingerprint: firefox, network: ws, ws-opts: {path: /vm, headers: {Host: m.example.com}}}
  - {name: 香港 ss, type: ss, server: s.example.com, port: 8388, cipher: aes-128-gcm, password: 密码, plugin: obfs, plugin-opts: {mode: tls, host: cdn.example.com}}
  - {name: hy1, type: hysteria2, server: h.example.com, port: 443, password: pw3, sni: h.example.com, obfs: salamander, obfs-password: ob}
  - {name: tu1, type: tuic, server: u.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000003, password: pw4, congestion-controller: bbr, udp-relay-mode: native, alpn: [h3], sni: u.example.com}
  - {name: sk1, type: socks5, server: k.example.com, port: 1080, username: u, password: p}
  - {name: ht1, type: http, server: p.example.com, port: 8080}
  - {name: unknown1, type: wireguard, server: w.example.com, port: 51820}
proxy-groups:
  - name: auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    proxies: [any1, tr1]
`

func TestResolveClash(t *testing.T) {
	infos, ok, err := Resolve(clashSample)
	if !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	want := []struct {
		name, protocol, host string
		port                 int
	}{
		{"any1", "anytls", "a.example.com", 6792},
		{"tr1", "trojan", "t.example.com", 443},
		{"vl1", "vless", "v.example.com", 443},
		{"vm1", "vmess", "m.example.com", 80},
		{"香港 ss", "shadowsocks", "s.example.com", 8388},
		{"hy1", "hysteria2", "h.example.com", 443},
		{"tu1", "tuic", "u.example.com", 443},
		{"sk1", "socks5", "k.example.com", 1080},
		{"ht1", "http", "p.example.com", 8080},
	}
	if len(infos) != len(want) {
		for _, i := range infos {
			t.Logf("got %s %s %s:%d", i.GetName(), i.GetProtocol(), i.GetHostname(), i.GetPort())
		}
		t.Fatalf("got %d nodes, want %d", len(infos), len(want))
	}
	for i, w := range want {
		g := infos[i]
		if g.GetName() != w.name || g.GetProtocol() != w.protocol || g.GetHostname() != w.host || g.GetPort() != w.port {
			t.Errorf("node %d: got %s %s %s:%d, want %s %s %s:%d", i, g.GetName(), g.GetProtocol(), g.GetHostname(), g.GetPort(), w.name, w.protocol, w.host, w.port)
		}
	}
	// reality and uTLS parameters must survive the mapping: a node that drops
	// them fails the handshake the provider configured.
	vless := infos[2].ExportToURL()
	for _, s := range []string{"pbk=pbk", "sid=abcd", "spx=%2Fspider", "fp=chrome"} {
		if !contains(vless, s) {
			t.Errorf("vless link %q lacks %q", vless, s)
		}
	}
	vmess := infos[3].ExportToURL()
	raw, err := base64.StdEncoding.WithPadding(base64.NoPadding).DecodeString(strings.TrimPrefix(vmess, "vmess://"))
	if err != nil {
		t.Fatalf("vmess link %q is not base64: %v", vmess, err)
	}
	if !contains(string(raw), `"fingerprint":"firefox"`) {
		t.Errorf("vmess body %s lacks the uTLS fingerprint", raw)
	}

	// the anytls link must carry what the outbound builder reads
	link := infos[0].ExportToURL()
	for _, s := range []string{"sni=sni.example.com", "anytls://pw1@"} {
		if !contains(link, s) {
			t.Errorf("anytls link %q lacks %q", link, s)
		}
	}
}

func TestResolveClashRejectsNonClash(t *testing.T) {
	if _, ok, _ := Resolve("trojan://pw@1.2.3.4:443#a\n"); ok {
		t.Error("a link list must not be taken for a Clash config")
	}
	if _, ok, err := Resolve("proxies:\n  - {name: x, type: wireguard, server: w, port: 1}\n"); !ok || err == nil {
		t.Error("a Clash config with only unsupported types must report an error")
	}
}

func TestResolveClashPreservesSkipCertVerifyAcrossProtocols(t *testing.T) {
	const yamlCfg = `
proxies:
  - {name: tr-insecure, type: trojan, server: t.example.com, port: 10151, password: pw, sni: m.ctrip.com, skip-cert-verify: true}
  - {name: tr-strict, type: trojan, server: t2.example.com, port: 443, password: pw, sni: t2.example.com}
  - {name: vl-insecure, type: vless, server: v.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000001, network: ws, tls: true, servername: m.ctrip.com, skip-cert-verify: true}
  - {name: vl-reality, type: vless, server: vr.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000001, network: tcp, tls: true, servername: cloudflare.com, skip-cert-verify: true, reality-opts: {public-key: pbk, short-id: abcd}}
  - {name: vm-insecure, type: vmess, server: m.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000002, alterId: 0, cipher: auto, tls: true, servername: m.ctrip.com, skip-cert-verify: true}
  - {name: any-insecure, type: anytls, server: a.example.com, port: 443, password: pw, sni: images.ctfassets.net, skip-cert-verify: true}
  - {name: hy-insecure, type: hysteria2, server: h.example.com, port: 443, password: pw, sni: m.ctrip.com, obfs: salamander, obfs-password: secretpw, skip-cert-verify: true}
  - {name: tu-insecure, type: tuic, server: u.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000003, password: pw, sni: m.ctrip.com, skip-cert-verify: true}
  - {name: jc-insecure, type: juicity, server: j.example.com, port: 443, uuid: 8f6d1a3b-0000-4000-8000-000000000004, password: pw, sni: m.ctrip.com, skip-cert-verify: true}
  - {name: https-insecure, type: http, server: hp.example.com, port: 8443, tls: true, sni: m.ctrip.com, skip-cert-verify: true}
  - {name: http-plain, type: http, server: h0.example.com, port: 8080, skip-cert-verify: true}
  - {name: ss-v2ray-insecure, type: ss, server: s1.example.com, port: 443, cipher: aes-128-gcm, password: pw, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: m.ctrip.com, path: /ws, skip-cert-verify: true}}
  - {name: ss-obfs-tls-insecure, type: ss, server: s2.example.com, port: 443, cipher: aes-128-gcm, password: pw, plugin: obfs, plugin-opts: {mode: tls, host: m.ctrip.com, skip-cert-verify: true}}
`
	infos, ok, err := Resolve(yamlCfg)
	if !ok || err != nil {
		t.Fatalf("Resolve failed: ok=%v err=%v", ok, err)
	}
	wantAutoPin := map[string]bool{
		"tr-insecure":          true,
		"tr-strict":            false,
		"vl-insecure":          true,
		"vl-reality":           false,
		"vm-insecure":          true,
		"any-insecure":         true,
		"hy-insecure":          true,
		"tu-insecure":          true,
		"jc-insecure":          true,
		"https-insecure":       true,
		"http-plain":           false,
		"ss-v2ray-insecure":    true,
		"ss-obfs-tls-insecure": true,
	}
	if len(infos) != len(wantAutoPin) {
		t.Fatalf("got %d nodes, want %d", len(infos), len(wantAutoPin))
	}
	for _, obj := range infos {
		_, got := serverObj.ShouldAutoPin(obj)
		want := wantAutoPin[obj.GetName()]
		if got != want {
			t.Errorf("node %q (%s): ShouldAutoPin=%v, want %v (url=%s)", obj.GetName(), obj.GetProtocol(), got, want, obj.ExportToURL())
		}
	}
}

func TestResolveClashCertFingerprint(t *testing.T) {
	const rawColonFP = "06:A0:FC:3B:B0:D0:BF:91:43:3A:3F:AC:EE:EE:2A:10:1F:5C:70:61:62:45:99:C1:2A:E9:41:E7:1C:2A:12:43"
	const wantHex = "06a0fc3bb0d0bf91433a3faceeee2a101f5c7061624599c12ae941e71c2a1243"

	yamlCfg := `
proxies:
  - {name: tr-fp, type: trojan, server: t.example.com, port: 443, password: pw, sni: m.ctrip.com, fingerprint: "` + rawColonFP + `", skip-cert-verify: true}
  - {name: hy-fp, type: hysteria2, server: h.example.com, port: 443, password: pw, sni: m.ctrip.com, fingerprint: "` + wantHex + `"}
  - {name: https-fp, type: http, server: hp.example.com, port: 443, tls: true, sni: m.ctrip.com, fingerprint: "` + wantHex + `"}
  - {name: ss-fp, type: ss, server: s.example.com, port: 443, cipher: aes-128-gcm, password: pw, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: m.ctrip.com, fingerprint: "` + wantHex + `"}}
  - {name: tr-utls-mistake, type: trojan, server: t2.example.com, port: 443, password: pw, sni: m.ctrip.com, fingerprint: "chrome", skip-cert-verify: true}
`
	infos, ok, err := Resolve(yamlCfg)
	if !ok || err != nil {
		t.Fatalf("Resolve failed: ok=%v err=%v", ok, err)
	}
	if len(infos) != 5 {
		t.Fatalf("got %d nodes, want 5", len(infos))
	}
	byName := make(map[string]serverObj.ServerObj, len(infos))
	for _, info := range infos {
		byName[info.GetName()] = info
	}

	for _, name := range []string{"tr-fp", "hy-fp", "https-fp", "ss-fp"} {
		obj := byName[name]
		p, ok := obj.(serverObj.CertPinnable)
		if !ok {
			t.Fatalf("%s does not implement CertPinnable", name)
		}
		if got := p.GetPinnedPeerCertSha256(); got != wantHex {
			t.Errorf("%s GetPinnedPeerCertSha256() = %q, want %q", name, got, wantHex)
		}
		// Explicit fingerprint takes precedence over TOFU auto-pin.
		if _, auto := serverObj.ShouldAutoPin(obj); auto {
			t.Errorf("%s with explicit fingerprint must not auto-pin", name)
		}
		cfg, err := obj.Configuration(serverObj.PriorInfo{Tag: "proxy"})
		if err != nil {
			t.Fatalf("%s Configuration failed: %v", name, err)
		}
		if got := cfg.CoreOutbound.StreamSettings.TLSSettings.PinnedPeerCertSha256; got != wantHex {
			t.Errorf("%s CoreOutbound pinnedPeerCertSha256 = %q, want %q", name, got, wantHex)
		}
	}

	// A non-SHA256 fingerprint ("chrome") must be ignored without breaking import or TOFU.
	mistake := byName["tr-utls-mistake"]
	if p := mistake.(serverObj.CertPinnable); p.GetPinnedPeerCertSha256() != "" {
		t.Fatalf("tr-utls-mistake unexpectedly got pin %q", p.GetPinnedPeerCertSha256())
	}
	if _, auto := serverObj.ShouldAutoPin(mistake); !auto {
		t.Fatalf("tr-utls-mistake with skip-cert-verify: true must still auto-pin")
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func buildLargeClashYAML(numProxies, numRules int) string {
	var b []byte
	b = append(b, "port: 7890\nallow-lan: true\ncommon_tls: &common_tls\n  tls: true\n  skip-cert-verify: false\nproxies:\n"...)
	for i := 0; i < numProxies; i++ {
		b = append(b, "  - name: node-"...)
		b = append(b, byte('0'+(i/10)%10), byte('0'+i%10))
		b = append(b, "\n    type: trojan\n    server: 198.51.100.1\n    port: 443\n    password: pass\n    <<: *common_tls\n"...)
	}
	b = append(b, "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - node-00\nrules:\n"...)
	for i := 0; i < numRules; i++ {
		b = append(b, "  - DOMAIN-SUFFIX,example-rule-domain.com,Proxy\n"...)
	}
	return string(b)
}

func TestTrimClashYAMLAfterProxiesAndAnchors(t *testing.T) {
	t.Run("preserves top-level anchors before proxies and drops trailing rules", func(t *testing.T) {
		raw := buildLargeClashYAML(5, 20000)
		trimmed := trimClashYAMLAfterProxies(raw)
		if len(trimmed) >= len(raw)/10 {
			t.Fatalf("expected trimmed YAML to be much smaller than full YAML: trimmed=%d full=%d", len(trimmed), len(raw))
		}
		if contains(trimmed, "rules:") || contains(trimmed, "proxy-groups:") {
			t.Fatalf("trimmed YAML still contains trailing sections")
		}
		infos, skipped, ok, err := ResolveWithSkipped(raw)
		if err != nil || !ok || skipped != 0 || len(infos) != 5 {
			t.Fatalf("ResolveWithSkipped got len=%d skipped=%d ok=%v err=%v", len(infos), skipped, ok, err)
		}
	})

	t.Run("supports zero-indented sequence items, BOM, and CRLF", func(t *testing.T) {
		raw := "\xef\xbb\xbfport: 7890\r\nproxies:\r\n- name: zero-indent-a\r\n  type: trojan\r\n  server: a.example.com\r\n  port: 443\r\n  password: p1\r\n- name: zero-indent-b\r\n  type: ss\r\n  server: b.example.com\r\n  port: 8388\r\n  cipher: aes-256-gcm\r\n  password: p2\r\nrules:\r\n  - MATCH,DIRECT\r\n"
		trimmed := trimClashYAMLAfterProxies(raw)
		if contains(trimmed, "rules:") {
			t.Fatalf("expected rules section to be trimmed, got:\n%s", trimmed)
		}
		infos, ok, err := Resolve(raw)
		if err != nil || !ok || len(infos) != 2 {
			t.Fatalf("Resolve got len=%d ok=%v err=%v", len(infos), ok, err)
		}
	})

	t.Run("handles inline flow sequence proxies without breaking", func(t *testing.T) {
		raw := "proxies: [{name: inline-tr, type: trojan, server: 1.2.3.4, port: 443, password: pw}]\nrules:\n  - MATCH,DIRECT\n"
		infos, ok, err := Resolve(raw)
		if err != nil || !ok || len(infos) != 1 {
			t.Fatalf("Resolve inline got len=%d ok=%v err=%v", len(infos), ok, err)
		}
	})

	t.Run("falls back to full raw YAML when trimmed slice cuts a multi-line quoted value", func(t *testing.T) {
		raw := "proxies:\n  - name: \"line1\nline2\"\n    type: trojan\n    server: 1.2.3.4\n    port: 443\n    password: pw\nrules:\n  - MATCH,DIRECT\n"
		if trimmed := trimClashYAMLAfterProxies(raw); len(trimmed) >= len(raw) {
			t.Fatalf("expected trimClashYAMLAfterProxies to cut before unindented continuation line")
		}
		infos, ok, err := Resolve(raw)
		if err != nil || !ok || len(infos) != 1 {
			t.Fatalf("Resolve fallback got len=%d ok=%v err=%v", len(infos), ok, err)
		}
	})
}

func BenchmarkResolveClashLargeRulesTrimmed(b *testing.B) {
	raw := buildLargeClashYAML(50, 20000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		infos, ok, err := Resolve(raw)
		if err != nil || !ok || len(infos) != 50 {
			b.Fatalf("unexpected result: len=%d ok=%v err=%v", len(infos), ok, err)
		}
	}
}

func BenchmarkResolveClashLargeRulesFullUnmarshal(b *testing.B) {
	raw := buildLargeClashYAML(50, 20000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var cfg clashConfig
		if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil || len(cfg.Proxies) != 50 {
			b.Fatalf("unexpected unmarshal: len=%d err=%v", len(cfg.Proxies), err)
		}
	}
}

