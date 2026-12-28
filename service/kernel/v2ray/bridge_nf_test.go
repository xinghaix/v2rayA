//go:build linux
// +build linux

package v2ray

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupBridgeNfTestPaths(t *testing.T, v4Content, v6Content *string) (string, string, *[]string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	v4Path := filepath.Join(dir, "bridge-nf-call-iptables")
	v6Path := filepath.Join(dir, "bridge-nf-call-ip6tables")
	if v4Content != nil {
		if err := os.WriteFile(v4Path, []byte(*v4Content), 0644); err != nil {
			t.Fatalf("write v4: %v", err)
		}
	}
	if v6Content != nil {
		if err := os.WriteFile(v6Path, []byte(*v6Content), 0644); err != nil {
			t.Fatalf("write v6: %v", err)
		}
	}

	prevV4, prevV6 := bridgeNfIPv4Path, bridgeNfIPv6Path
	prevWarn, prevInfo := bridgeNfWarnFn, bridgeNfInfoFn
	bridgeNfIPv4Path = v4Path
	bridgeNfIPv6Path = v6Path
	bridgeNfMu.Lock()
	bridgeNfV4Old = bridgeNfSaved{}
	bridgeNfV6Old = bridgeNfSaved{}
	bridgeNfMu.Unlock()

	var warns, infos []string
	bridgeNfWarnFn = func(format string, v ...interface{}) {
		warns = append(warns, fmt.Sprintf(format, v...))
	}
	bridgeNfInfoFn = func(format string, v ...interface{}) {
		infos = append(infos, fmt.Sprintf(format, v...))
	}

	t.Cleanup(func() {
		bridgeNfMu.Lock()
		bridgeNfV4Old = bridgeNfSaved{}
		bridgeNfV6Old = bridgeNfSaved{}
		bridgeNfMu.Unlock()
		bridgeNfIPv4Path = prevV4
		bridgeNfIPv6Path = prevV6
		bridgeNfWarnFn = prevWarn
		bridgeNfInfoFn = prevInfo
	})

	return v4Path, v6Path, &warns, &infos
}

func readTrimmed(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.TrimSpace(string(b))
}

func TestBridgeNfDisableAndRestoreLifecycle(t *testing.T) {
	one := "1\n"
	v4Path, v6Path, warns, _ := setupBridgeNfTestPaths(t, &one, &one)

	// Enable: saves "1" and writes "0".
	applyTproxyBridgeNf(true, true)
	if got := readTrimmed(t, v4Path); got != "0" {
		t.Fatalf("v4 = %q, want 0", got)
	}
	if got := readTrimmed(t, v6Path); got != "0" {
		t.Fatalf("v6 = %q, want 0", got)
	}
	if len(*warns) != 0 {
		t.Fatalf("unexpected warnings: %v", *warns)
	}

	// Second apply while already 0 must NOT clobber the saved original "1".
	applyTproxyBridgeNf(true, true)
	if got := readTrimmed(t, v4Path); got != "0" {
		t.Fatalf("v4 after repeat apply = %q, want 0", got)
	}

	// Teardown restores both to "1".
	restoreTproxyBridgeNf()
	if got := readTrimmed(t, v4Path); got != "1" {
		t.Fatalf("v4 after restore = %q, want 1", got)
	}
	if got := readTrimmed(t, v6Path); got != "1" {
		t.Fatalf("v6 after restore = %q, want 1", got)
	}
}

func TestBridgeNfAlreadyZeroNeverFlipsToOne(t *testing.T) {
	zero := "0\n"
	v4Path, v6Path, warns, _ := setupBridgeNfTestPaths(t, &zero, &zero)

	applyTproxyBridgeNf(true, true)
	restoreTproxyBridgeNf()
	if got := readTrimmed(t, v4Path); got != "0" {
		t.Fatalf("v4 = %q, want 0", got)
	}
	if got := readTrimmed(t, v6Path); got != "0" {
		t.Fatalf("v6 = %q, want 0", got)
	}
	if len(*warns) != 0 {
		t.Fatalf("unexpected warnings: %v", *warns)
	}
}

func TestBridgeNfMissingFilesSilentNoop(t *testing.T) {
	_, _, warns, infos := setupBridgeNfTestPaths(t, nil, nil)

	applyTproxyBridgeNf(true, true)
	applyTproxyBridgeNf(false, true)
	restoreTproxyBridgeNf()

	if len(*warns) != 0 || len(*infos) != 0 {
		t.Fatalf("expected silent no-op when br_netfilter files absent, got warns=%v infos=%v", *warns, *infos)
	}
}

func TestBridgeNfDisabledWarnsWhenActiveAndRestoresPrevious(t *testing.T) {
	one := "1\n"
	v4Path, v6Path, warns, _ := setupBridgeNfTestPaths(t, &one, &one)

	// First disable, then toggle setting off: must restore "1" and warn with actionable commands.
	applyTproxyBridgeNf(true, true)
	applyTproxyBridgeNf(false, true)
	if got := readTrimmed(t, v4Path); got != "1" || readTrimmed(t, v6Path) != "1" {
		t.Fatalf("toggling off did not restore originals: v4=%s v6=%s", readTrimmed(t, v4Path), readTrimmed(t, v6Path))
	}
	if len(*warns) != 1 {
		t.Fatalf("expected 1 warning when active while disabled, got %d: %v", len(*warns), *warns)
	}
	msg := (*warns)[0]
	for _, want := range []string{
		"net.bridge.bridge-nf-call-iptables=1",
		"net.bridge.bridge-nf-call-ip6tables=1",
		"privileged: true",
		"- /proc/sys/net/bridge:/proc/sys/net/bridge:rw",
		"sysctl -w net.bridge.bridge-nf-call-iptables=0",
		"sysctl -w net.bridge.bridge-nf-call-ip6tables=0",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("warning missing %q: %s", want, msg)
		}
	}
}

func TestBridgeNfReadOnlyDegradesGracefullyWithGuidance(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0444 does not block writes for root")
	}
	one := "1\n"
	v4Path, v6Path, warns, _ := setupBridgeNfTestPaths(t, &one, &one)
	if err := os.Chmod(v4Path, 0444); err != nil {
		t.Fatalf("chmod v4: %v", err)
	}
	if err := os.Chmod(v6Path, 0444); err != nil {
		t.Fatalf("chmod v6: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(v4Path, 0644)
		_ = os.Chmod(v6Path, 0644)
	})

	applyTproxyBridgeNf(true, true)
	if len(*warns) != 2 {
		t.Fatalf("expected 2 write-failure warnings, got %d: %v", len(*warns), *warns)
	}
	for _, msg := range *warns {
		for _, want := range []string{
			"privileged: true",
			"- /proc/sys/net/bridge:/proc/sys/net/bridge:rw",
			"sysctl -w net.bridge.bridge-nf-call-iptables=0",
			"sysctl -w net.bridge.bridge-nf-call-ip6tables=0",
		} {
			if !strings.Contains(msg, want) {
				t.Fatalf("warning missing %q: %s", want, msg)
			}
		}
	}
}
