//go:build linux
// +build linux

package v2ray

import (
	"os"
	"strings"
	"sync"

	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const bridgeNfGuidance = "Docker: add privileged: true or - /proc/sys/net/bridge:/proc/sys/net/bridge:rw; host: sysctl -w net.bridge.bridge-nf-call-iptables=0 && sysctl -w net.bridge.bridge-nf-call-ip6tables=0"

type bridgeNfSaved struct {
	saved bool
	value string
}

// Overridable in unit tests.
var (
	bridgeNfIPv4Path = "/proc/sys/net/bridge/bridge-nf-call-iptables"
	bridgeNfIPv6Path = "/proc/sys/net/bridge/bridge-nf-call-ip6tables"
	bridgeNfWarnFn   = log.Warn
	bridgeNfInfoFn   = log.Info

	bridgeNfMu    sync.Mutex
	bridgeNfV4Old bridgeNfSaved
	bridgeNfV6Old bridgeNfSaved
)

// applyTproxyBridgeNf manages net.bridge.bridge-nf-call-ip{,6}tables while
// TPROXY is active. When br_netfilter intercepts bridged LAN packets at L2
// (common on routers running dockerd), kernel ip_rcv_core calls skb_orphan()
// after L2 TPROXY and drops the socket association, causing bridged LAN
// clients to time out.
//
// When disable is true, any active "1" sysctl is saved once and set to "0" so
// restoreTproxyBridgeNf() can put the original value back on teardown. Write
// failures (for example read-only /proc/sys inside unprivileged Docker) degrade
// gracefully to a warning instead of aborting TPROXY startup.
func applyTproxyBridgeNf(disable bool, ipv6 bool) {
	bridgeNfMu.Lock()
	defer bridgeNfMu.Unlock()

	if !disable {
		restoreBridgeNfLocked()
		var active []string
		if val, ok := readBridgeNfValue(bridgeNfIPv4Path); ok && val == "1" {
			active = append(active, "net.bridge.bridge-nf-call-iptables=1")
		}
		if ipv6 {
			if val, ok := readBridgeNfValue(bridgeNfIPv6Path); ok && val == "1" {
				active = append(active, "net.bridge.bridge-nf-call-ip6tables=1")
			}
		}
		if len(active) > 0 {
			bridgeNfWarnFn(
				"TPROXY: detected %s; br_netfilter can break TPROXY for bridged LAN clients. Enable \"Disable bridge-nf-call-iptables\" in Settings or disable it manually (%s)",
				strings.Join(active, ", "),
				bridgeNfGuidance,
			)
		}
		return
	}

	disableBridgeNfOne(bridgeNfIPv4Path, "net.bridge.bridge-nf-call-iptables", &bridgeNfV4Old)
	disableBridgeNfOne(bridgeNfIPv6Path, "net.bridge.bridge-nf-call-ip6tables", &bridgeNfV6Old)
}

func readBridgeNfValue(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func disableBridgeNfOne(path, key string, saved *bridgeNfSaved) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		bridgeNfWarnFn("TPROXY: cannot read %s (%v); %s", path, err, bridgeNfGuidance)
		return
	}
	cur := strings.TrimSpace(string(b))
	if cur == "0" {
		return
	}
	if err := os.WriteFile(path, []byte("0\n"), 0644); err != nil {
		bridgeNfWarnFn(
			"TPROXY: failed to set %s=0 (%v); bridged LAN clients may time out while br_netfilter is active (%s)",
			key, err, bridgeNfGuidance,
		)
		return
	}
	if !saved.saved {
		*saved = bridgeNfSaved{saved: true, value: cur}
	}
	bridgeNfInfoFn("TPROXY: temporarily set %s=0 (was %s; will restore when TPROXY stops)", key, cur)
}

// restoreTproxyBridgeNf restores any bridge-nf sysctl values previously
// modified by applyTproxyBridgeNf.
func restoreTproxyBridgeNf() {
	bridgeNfMu.Lock()
	defer bridgeNfMu.Unlock()
	restoreBridgeNfLocked()
}

func restoreBridgeNfLocked() {
	restoreBridgeNfOne(bridgeNfIPv4Path, "net.bridge.bridge-nf-call-iptables", &bridgeNfV4Old)
	restoreBridgeNfOne(bridgeNfIPv6Path, "net.bridge.bridge-nf-call-ip6tables", &bridgeNfV6Old)
}

func restoreBridgeNfOne(path, key string, saved *bridgeNfSaved) {
	if !saved.saved {
		return
	}
	prev := saved.value
	*saved = bridgeNfSaved{}
	if err := os.WriteFile(path, []byte(prev+"\n"), 0644); err != nil {
		if !os.IsNotExist(err) {
			bridgeNfWarnFn("TPROXY: failed to restore %s=%s (%v)", key, prev, err)
		}
		return
	}
	bridgeNfInfoFn("TPROXY: restored %s=%s", key, prev)
}
