package v2ray

import (
	"bytes"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func socksInfo(outbound, server string) serverInfo {
	return serverInfo{
		Info:         &serverObj.SOCKS{Name: server, Server: server, Port: 1080, Protocol: "socks5"},
		OutboundName: outbound,
	}
}

func unsupportedRealityWSInfo(outbound, name string) serverInfo {
	obj, err := serverObj.NewFromLink("vless", "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?type=ws&security=reality&sni=example.com&pbk=key&fp=chrome#"+name)
	if err != nil {
		panic(err)
	}
	return serverInfo{
		Info:         obj,
		OutboundName: outbound,
	}
}

func TestBalancedSnapshotNodeIPs(t *testing.T) {
	tmpl := &Template{}
	data := NewServerData([]serverInfo{socksInfo("proxy", "192.0.2.1"), socksInfo("proxy", "192.0.2.2")})
	if _, _, err := tmpl.resolveOutbounds(data); err != nil {
		t.Fatal(err)
	}
	ips := collectNodeIPs(tmpl)
	sort.Strings(ips)
	if want := []string{"192.0.2.1", "192.0.2.2"}; !reflect.DeepEqual(ips, want) {
		t.Fatalf("snapshot bypass IPs: %v, want %v", ips, want)
	}
}

func TestNewTemplateSkipsIsolatedUnsupportedMemberAndPreservesIndices(t *testing.T) {
	setting := configure.NewSetting()
	setting.DnsMode = configure.DnsModeOff
	tmpl, err := NewTemplate([]serverInfo{
		unsupportedRealityWSInfo("proxy", "bad-reality-ws"),
		socksInfo("proxy", "192.0.2.1"),
		socksInfo("proxy", "192.0.2.2"),
	}, setting)
	if err != nil {
		t.Fatalf("NewTemplate failed despite healthy group members: %v", err)
	}
	defer tmpl.Close()

	wantTags := []string{"", GroupWrapper("192.0.2.1"), GroupWrapper("192.0.2.2")}
	if !reflect.DeepEqual(tmpl.OutboundTags, wantTags) {
		t.Fatalf("OutboundTags = %v, want %v", tmpl.OutboundTags, wantTags)
	}
	if len(tmpl.Routing.Balancers) != 1 {
		t.Fatalf("balancers = %+v, want 1", tmpl.Routing.Balancers)
	}
	bal := tmpl.Routing.Balancers[0]
	wantSelector := []string{GroupWrapper("192.0.2.1"), GroupWrapper("192.0.2.2")}
	if !reflect.DeepEqual(bal.Selector, wantSelector) || bal.FallbackTag != GroupWrapper("192.0.2.1") {
		t.Fatalf("balancer = %+v, want selector=%v fallback=%s", bal, wantSelector, GroupWrapper("192.0.2.1"))
	}
	if tmpl.MultiObservatory == nil || len(tmpl.MultiObservatory.Observers) != 1 ||
		!reflect.DeepEqual(tmpl.MultiObservatory.Observers[0].Settings.SubjectSelector, wantSelector) {
		t.Fatalf("multiObservatory = %+v, want selector=%v", tmpl.MultiObservatory, wantSelector)
	}
}

func TestNewTemplateReducesTwoMemberGroupWhenOneUnsupported(t *testing.T) {
	setting := configure.NewSetting()
	setting.DnsMode = configure.DnsModeOff
	tmpl, err := NewTemplate([]serverInfo{
		unsupportedRealityWSInfo("proxy", "bad-reality-ws"),
		socksInfo("proxy", "192.0.2.1"),
	}, setting)
	if err != nil {
		t.Fatalf("NewTemplate failed: %v", err)
	}
	defer tmpl.Close()

	if want := []string{"", "proxy"}; !reflect.DeepEqual(tmpl.OutboundTags, want) {
		t.Fatalf("OutboundTags = %v, want %v", tmpl.OutboundTags, want)
	}
	if len(tmpl.Routing.Balancers) != 0 {
		t.Fatalf("expected single surviving member to become direct outbound, got balancers %+v", tmpl.Routing.Balancers)
	}
}

func TestNewTemplateIsolatesAllUnsupportedSecondaryGroupAndFailsOnlyWhenNoneValid(t *testing.T) {
	setting := configure.NewSetting()
	setting.DnsMode = configure.DnsModeOff
	if _, err := NewTemplate([]serverInfo{
		unsupportedRealityWSInfo("proxy", "only-bad"),
	}, setting); err == nil || !strings.Contains(strings.ToLower(err.Error()), "reality") {
		t.Fatalf("expected error when zero valid nodes remain anywhere, got %v", err)
	}

	// Secondary group "jp" loses all its nodes while "proxy" (another subscription) stays healthy.
	setupActiveOutboundTest(t, []string{"jp"}, "jp")
	tmpl, err := NewTemplate([]serverInfo{
		socksInfo("proxy", "192.0.2.1"),
		unsupportedRealityWSInfo("jp", "only-bad-in-jp"),
	}, setting)
	if err != nil {
		t.Fatalf("secondary all-unsupported group must not break healthy proxy group: %v", err)
	}
	defer tmpl.Close()

	if tmpl.EffectiveOutbound != "proxy" {
		t.Fatalf("EffectiveOutbound = %q, want fallback to healthy proxy (not blackholed jp)", tmpl.EffectiveOutbound)
	}
	var foundJPBlackhole bool
	for _, ob := range tmpl.Outbounds {
		if ob.Tag == "jp" {
			if ob.Protocol != "blackhole" {
				t.Fatalf("isolated jp outbound protocol = %q, want blackhole", ob.Protocol)
			}
			foundJPBlackhole = true
		}
	}
	if !foundJPBlackhole {
		t.Fatalf("expected fail-closed blackhole placeholder for dead group jp in outbounds: %+v", tmpl.Outbounds)
	}
}

func TestGetConnectedServerObjsSkipsStaleRefWhenHealthyExists(t *testing.T) {
	prevConnects := configure.GetConnectedServers()
	if err := configure.AppendServers([]*configure.ServerRaw{{
		ServerObj: &serverObj.SOCKS{Name: "healthy-socks", Server: "127.0.0.1", Port: 1080, Protocol: "socks5"},
	}}); err != nil {
		t.Fatal(err)
	}
	goodID := configure.GetLenServers()
	t.Cleanup(func() {
		_ = configure.ClearConnects("proxy")
		if prevConnects != nil && prevConnects.Len() > 0 {
			_ = configure.OverwriteConnects(prevConnects)
		}
		_ = configure.RemoveServers([]int{goodID - 1})
	})

	_ = configure.ClearConnects("proxy")
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 999999, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: goodID, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}

	objs, infos, err := getConnectedServerObjs()
	if err != nil {
		t.Fatalf("stale ref should not break healthy node: %v", err)
	}
	if len(objs) != 1 || len(infos) != 1 || objs[0].GetName() != "healthy-socks" {
		t.Fatalf("got objs=%d infos=%+v, want single healthy-socks", len(objs), infos)
	}

	// Only stale ref left must still fail fast.
	_ = configure.ClearConnects("proxy")
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 999999, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := getConnectedServerObjs(); err == nil {
		t.Fatal("expected error when zero connected servers can be located")
	}
}

func TestTemplateTracksIsolatedAndTag2Link(t *testing.T) {
	bad := unsupportedRealityWSInfo("proxy", "bad-ws")
	good1 := serverInfo{
		Info:         &serverObj.SOCKS{Name: "dup", Server: "10.0.0.1", Port: 1080, Protocol: "socks5"},
		OutboundName: "proxy",
	}
	good2 := serverInfo{
		Info:         &serverObj.SOCKS{Name: "dup", Server: "10.0.0.2", Port: 1080, Protocol: "socks5"},
		OutboundName: "proxy",
	}
	wantGood1URL := good1.Info.ExportToURL()
	wantGood2URL := good2.Info.ExportToURL()

	setting := configure.NewSetting()
	tmpl, err := NewTemplate([]serverInfo{bad, good1, good2}, setting)
	if err != nil {
		t.Fatalf("NewTemplate failed: %v", err)
	}
	defer tmpl.Close()

	if reason := tmpl.IsolatedByLink[bad.Info.ExportToURL()]; !strings.Contains(strings.ToLower(reason), "unsupported") {
		t.Fatalf("expected IsolatedByLink for bad node, got %+v", tmpl.IsolatedByLink)
	}
	// Tag2Link must preserve pre-NewServerData URLs even when duplicate names are renamed.
	seen := map[string]bool{}
	for _, link := range tmpl.Tag2Link {
		seen[link] = true
	}
	if !seen[wantGood1URL] || !seen[wantGood2URL] {
		t.Fatalf("Tag2Link did not preserve original URLs: got %+v, want %q and %q", tmpl.Tag2Link, wantGood1URL, wantGood2URL)
	}
}

func TestParseCoreIsolationLineAndLogWriter(t *testing.T) {
	tests := []struct {
		line       string
		wantTag    string
		wantReason string
		wantOK     bool
	}{
		{
			line:       "2026/12/25 13:00:00.123456 [Warning] v2raya-core: skipped invalid outbound with tag proxy-2: failed to build outbound: short pbk",
			wantTag:    "proxy-2",
			wantReason: "failed to build outbound: short pbk",
			wantOK:     true,
		},
		{
			line:       "2026/12/25 13:00:00.123456 [Warning] v2raya-core: isolated invalid outbound with tag sub-b via blackhole: unsupported settings",
			wantTag:    "sub-b",
			wantReason: "unsupported settings",
			wantOK:     true,
		},
		{
			line:   "2026/12/25 13:00:00.123456 [Info] v2raya-core: reading config: /etc/v2raya/config.json",
			wantOK: false,
		},
	}
	for _, tc := range tests {
		tag, reason, ok := parseCoreIsolationLine(tc.line)
		if ok != tc.wantOK || tag != tc.wantTag || reason != tc.wantReason {
			t.Fatalf("parseCoreIsolationLine(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.line, tag, reason, ok, tc.wantTag, tc.wantReason, tc.wantOK)
		}
	}

	var dst bytes.Buffer
	proc := &Process{}
	tag2Link := map[string]string{
		"proxy-2": "vless://bad-pbk",
		"sub-b":   "vless://bad-sub",
	}
	w := newCoreLogWriter(&dst, func(line string) {
		if tag, reason, ok := parseCoreIsolationLine(line); ok {
			if link := tag2Link[tag]; link != "" {
				proc.recordIsolated(link, reason)
			}
		}
	})
	// Deliver chunks split across line boundaries to verify line buffering.
	chunks := []string{
		"2026/12/25 13:00:00 [Warning] v2raya-core: skipped invalid outbound with ",
		"tag proxy-2: invalid pbk\n2026/12/25 13:00:00 [Warning] v2raya-core: isolated ",
		"invalid outbound with tag sub-b via blackhole: bad transport\n",
	}
	for _, c := range chunks {
		if _, err := w.Write([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	got := proc.IsolatedByLink()
	if got["vless://bad-pbk"] != "invalid pbk" || got["vless://bad-sub"] != "bad transport" {
		t.Fatalf("unexpected IsolatedByLink: %+v", got)
	}
	// Mutating returned map must not mutate Process state.
	got["vless://bad-pbk"] = "mutated"
	if again := proc.IsolatedByLink(); again["vless://bad-pbk"] != "invalid pbk" {
		t.Fatalf("IsolatedByLink did not return a copy: %+v", again)
	}
}

func TestTemplateUsesModernSockoptAndWSHost(t *testing.T) {
	wsNode := serverInfo{
		Info: &serverObj.V2Ray{
			Ps:       "ws-node",
			Add:      "example.com",
			Port:     "443",
			ID:       "00000000-0000-0000-0000-000000000001",
			Net:      "ws",
			Path:     "/ws",
			Host:     "cdn.example.com",
			TLS:      "tls",
			Protocol: "vless",
		},
		OutboundName: "proxy",
	}
	setting := configure.NewSetting()
	tmpl, err := NewTemplate([]serverInfo{wsNode}, setting)
	if err != nil {
		t.Fatalf("NewTemplate failed: %v", err)
	}
	defer tmpl.Close()

	raw := string(tmpl.ToConfigBytes())
	var directFound, proxyFound bool
	for _, out := range tmpl.Outbounds {
		if out.Tag == "direct" && out.Protocol == "freedom" {
			directFound = true
			if out.Settings.DomainStrategy != "" {
				t.Fatalf("direct freedom outbound must not set deprecated settings.domainStrategy=%q", out.Settings.DomainStrategy)
			}
			if out.StreamSettings == nil || out.StreamSettings.Sockopt == nil || out.StreamSettings.Sockopt.DomainStrategy != "UseIP" {
				t.Fatalf("direct freedom outbound missing sockopt.domainStrategy=UseIP: %+v", out.StreamSettings)
			}
		}
		if out.Protocol == "vless" {
			proxyFound = true
			if out.StreamSettings == nil || out.StreamSettings.WsSettings == nil {
				t.Fatalf("expected wsSettings on vless ws outbound")
			}
			ws := out.StreamSettings.WsSettings
			if ws.Host != "cdn.example.com" || ws.Headers != nil {
				t.Fatalf("expected top-level wsSettings.host without deprecated headers.Host, got %+v", ws)
			}
		}
	}
	if !directFound || !proxyFound {
		t.Fatalf("missing expected outbounds (direct=%v proxy=%v)", directFound, proxyFound)
	}
	if strings.Contains(raw, `"headers":{"Host"`) {
		t.Fatalf("serialized config still contains deprecated ws headers.Host:\n%s", raw)
	}
}

