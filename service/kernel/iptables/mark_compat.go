package iptables

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const legacyMarkProbeChain = "V2_MARK_PROBE"

var (
	legacyMarkProbeMu         sync.Mutex
	connmarkFallbackWarned    atomic.Bool
	legacyUseConnmarkFallback = probeLegacyConnmarkFallback
)

// probeLegacyConnmarkFallback detects vendor kernels (such as Xiaomi/QSDK 5.4)
// whose xt_mark MARK target ABI differs from standard userspace iptables-legacy
// (e.g. "MARK.2 target: invalid size 16 (kernel) != (user) 8") while CONNMARK
// works normally. Standard kernels and unprivileged callers return false so the
// emitted rules stay identical to upstream.
func probeLegacyConnmarkFallback(bin string) bool {
	legacyMarkProbeMu.Lock()
	defer legacyMarkProbeMu.Unlock()

	resolved := rewriteIptablesCommands(bin)
	_ = executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-F", legacyMarkProbeChain}, "")
	_ = executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-X", legacyMarkProbeChain}, "")
	if err := executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-N", legacyMarkProbeChain}, ""); err != nil {
		return false
	}
	defer func() {
		_ = executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-F", legacyMarkProbeChain}, "")
		_ = executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-X", legacyMarkProbeChain}, "")
	}()

	markErr := executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-A", legacyMarkProbeChain, "-j", "MARK", "--set-xmark", "0x40/0x40"}, "")
	if markErr == nil {
		return false
	}
	if err := executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-A", legacyMarkProbeChain, "-j", "CONNMARK", "--set-xmark", "0x40/0x40"}, ""); err != nil {
		return false
	}
	if err := executeCommandWithInput(resolved, []string{"-w", "2", "-t", "mangle", "-A", legacyMarkProbeChain, "-j", "CONNMARK", "--restore-mark", "--nfmask", "0x40", "--ctmask", "0x40"}, ""); err != nil {
		return false
	}
	if connmarkFallbackWarned.CompareAndSwap(false, true) {
		log.Warn("iptables %s: -j MARK --set-xmark rejected by kernel (%v); falling back to CONNMARK for TPROXY marking", resolved, markErr)
	}
	return true
}

func legacyTpMarkChainRules(bin string, useConnmark bool) string {
	if useConnmark {
		return fmt.Sprintf(`%s -w 2 -t mangle -A TP_MARK -p tcp -m tcp --syn -j CONNMARK --set-xmark 0x40/0x40
%s -w 2 -t mangle -A TP_MARK -p udp -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x40/0x40
%s -w 2 -t mangle -A TP_MARK -j CONNMARK --restore-mark --nfmask 0x40 --ctmask 0x40
`, bin, bin, bin)
	}
	return fmt.Sprintf(`%s -w 2 -t mangle -A TP_MARK -p tcp -m tcp --syn -j MARK --set-xmark 0x40/0x40
%s -w 2 -t mangle -A TP_MARK -p udp -m conntrack --ctstate NEW -j MARK --set-xmark 0x40/0x40
%s -w 2 -t mangle -A TP_MARK -j CONNMARK --save-mark
`, bin, bin, bin)
}
