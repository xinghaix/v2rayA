package touch

import (
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func TestServerRawsToServersSetsIsolatedReasonFromStaticAndRuntime(t *testing.T) {
	badWSReality, err := serverObj.NewFromLink("vless", "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?type=ws&security=reality&sni=example.com&pbk=key&fp=chrome#bad-ws")
	if err != nil {
		t.Fatal(err)
	}
	badPBK, err := serverObj.NewFromLink("vless", "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.5:443?type=tcp&security=reality&sni=example.com&pbk=short&fp=chrome#bad-pbk")
	if err != nil {
		t.Fatal(err)
	}
	good := &serverObj.SOCKS{Name: "good", Server: "127.0.0.1", Port: 1080, Protocol: "socks5"}

	raws := []configure.ServerRaw{
		{ServerObj: badWSReality},
		{ServerObj: badPBK},
		{ServerObj: good},
	}

	// Stopped core (no runtime map): static compatibility still flags bad-ws,
	// while runtime-only issues (bad-pbk) and valid nodes stay clean.
	stopped := serverRawsToServers(raws, nil)
	if !strings.Contains(strings.ToLower(stopped[0].IsolatedReason), "unsupported") {
		t.Fatalf("expected static isolatedReason for bad-ws, got %q", stopped[0].IsolatedReason)
	}
	if stopped[1].IsolatedReason != "" {
		t.Fatalf("expected empty static isolatedReason for bad-pbk, got %q", stopped[1].IsolatedReason)
	}
	if stopped[2].IsolatedReason != "" {
		t.Fatalf("expected empty isolatedReason for valid node, got %q", stopped[2].IsolatedReason)
	}

	// Running core reports runtime isolation reason for bad-pbk.
	runtimeMap := map[string]string{
		badPBK.ExportToURL(): "failed to build outbound: invalid pbk length",
	}
	running := serverRawsToServers(raws, runtimeMap)
	if !strings.Contains(strings.ToLower(running[0].IsolatedReason), "unsupported") {
		t.Fatalf("expected static isolatedReason for bad-ws when running, got %q", running[0].IsolatedReason)
	}
	if running[1].IsolatedReason != "failed to build outbound: invalid pbk length" {
		t.Fatalf("expected runtime isolatedReason for bad-pbk, got %q", running[1].IsolatedReason)
	}
	if running[2].IsolatedReason != "" {
		t.Fatalf("expected empty isolatedReason for valid node, got %q", running[2].IsolatedReason)
	}
}

func TestServerRawsToServersSkipsNilServerObj(t *testing.T) {
	good := &serverObj.SOCKS{Name: "good", Server: "127.0.0.1", Port: 1080, Protocol: "socks5"}
	raws := []configure.ServerRaw{
		{ServerObj: nil},
		{ServerObj: good},
	}
	got := serverRawsToServers(raws, nil)
	if len(got) != 1 || got[0].Name != "good" || got[0].ID != 2 {
		t.Fatalf("unexpected servers after skipping nil entry: %+v", got)
	}
}

