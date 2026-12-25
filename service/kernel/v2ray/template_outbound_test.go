package v2ray

import (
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

func TestNewTemplateFailsWhenEntireGroupUnsupported(t *testing.T) {
	setting := configure.NewSetting()
	setting.DnsMode = configure.DnsModeOff
	if _, err := NewTemplate([]serverInfo{
		unsupportedRealityWSInfo("proxy", "only-bad"),
	}, setting); err == nil || !strings.Contains(strings.ToLower(err.Error()), "reality") {
		t.Fatalf("expected error for all-unsupported single group, got %v", err)
	}
	if _, err := NewTemplate([]serverInfo{
		socksInfo("proxy", "192.0.2.1"),
		unsupportedRealityWSInfo("jp", "only-bad-in-jp"),
	}, setting); err == nil || !strings.Contains(strings.ToLower(err.Error()), "reality") {
		t.Fatalf("expected error when secondary group has zero valid nodes, got %v", err)
	}
}
