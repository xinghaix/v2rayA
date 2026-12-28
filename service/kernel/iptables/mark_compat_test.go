package iptables

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProbeLegacyConnmarkFallback(t *testing.T) {
	tests := []struct {
		name           string
		failCreate     bool
		failMark       bool
		failConnSet    bool
		failConnRest   bool
		wantFallback   bool
		wantCleaned    bool
		wantConnProbed bool
	}{
		{
			name:           "standard kernel MARK succeeds",
			wantFallback:   false,
			wantCleaned:    true,
			wantConnProbed: false,
		},
		{
			name:           "vendor kernel MARK ABI mismatch falls back to CONNMARK",
			failMark:       true,
			wantFallback:   true,
			wantCleaned:    true,
			wantConnProbed: true,
		},
		{
			name:           "unprivileged caller cannot create probe chain",
			failCreate:     true,
			wantFallback:   false,
			wantCleaned:    false,
			wantConnProbed: false,
		},
		{
			name:           "both MARK and CONNMARK set fail",
			failMark:       true,
			failConnSet:    true,
			wantFallback:   false,
			wantCleaned:    true,
			wantConnProbed: true,
		},
		{
			name:           "MARK fails and CONNMARK restore fails",
			failMark:       true,
			failConnRest:   true,
			wantFallback:   false,
			wantCleaned:    true,
			wantConnProbed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oldExec := executeCommandWithInput
			oldAvail := commandAvailable
			prevWarned := connmarkFallbackWarned.Swap(false)
			t.Cleanup(func() {
				executeCommandWithInput = oldExec
				commandAvailable = oldAvail
				connmarkFallbackWarned.Store(prevWarned)
			})

			commandAvailable = func(string) bool { return false }

			var calls []string
			var chainExists bool
			var connProbed bool
			executeCommandWithInput = func(command string, args []string, _ string) error {
				line := command + " " + strings.Join(args, " ")
				calls = append(calls, line)
				switch {
				case containsArg(args, "-N"):
					if tc.failCreate {
						return errors.New("permission denied")
					}
					chainExists = true
					return nil
				case containsArg(args, "-X"):
					chainExists = false
					return nil
				case containsArg(args, "MARK"):
					if tc.failMark {
						return errors.New("iptables: Invalid argument. Run `dmesg' for more information.")
					}
					return nil
				case containsArg(args, "CONNMARK") && containsArg(args, "--set-xmark"):
					connProbed = true
					if tc.failConnSet {
						return errors.New("connmark set unsupported")
					}
					return nil
				case containsArg(args, "CONNMARK") && containsArg(args, "--restore-mark"):
					connProbed = true
					if tc.failConnRest {
						return errors.New("connmark restore unsupported")
					}
					return nil
				default:
					return nil
				}
			}

			got := probeLegacyConnmarkFallback("iptables")
			if got != tc.wantFallback {
				t.Fatalf("probeLegacyConnmarkFallback() = %v, want %v (calls: %v)", got, tc.wantFallback, calls)
			}
			if connProbed != tc.wantConnProbed {
				t.Errorf("connProbed = %v, want %v", connProbed, tc.wantConnProbed)
			}
			if chainExists {
				t.Errorf("probe chain %q was left behind (calls: %v)", legacyMarkProbeChain, calls)
			}
			if tc.wantCleaned {
				last := calls[len(calls)-1]
				if !strings.Contains(last, "-X "+legacyMarkProbeChain) {
					t.Errorf("last call = %q, want cleanup -X %s", last, legacyMarkProbeChain)
				}
			}
			if tc.wantFallback != connmarkFallbackWarned.Load() {
				t.Errorf("connmarkFallbackWarned = %v, want %v", connmarkFallbackWarned.Load(), tc.wantFallback)
			}
		})
	}
}

func TestLegacyTproxyConnmarkFallbackRules(t *testing.T) {
	oldFallback := legacyUseConnmarkFallback
	t.Cleanup(func() { legacyUseConnmarkFallback = oldFallback })

	t.Run("fallback enabled with dnsHijack true", func(t *testing.T) {
		legacyUseConnmarkFallback = func(string) bool { return true }
		rules := legacyTproxyRules(t, true)

		if strings.Contains(rules, "-j MARK ") {
			t.Fatalf("fallback rules must not contain -j MARK:\n%s", rules)
		}
		for _, want := range []string{
			"iptables -w 2 -t mangle -A TP_MARK -p tcp -m tcp --syn -j CONNMARK --set-xmark 0x40/0x40",
			"iptables -w 2 -t mangle -A TP_MARK -p udp -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x40/0x40",
			"iptables -w 2 -t mangle -A TP_MARK -j CONNMARK --restore-mark --nfmask 0x40 --ctmask 0x40",
			"iptables -w 2 -t mangle -A DNS_MARK -m mark --mark 0x80/0x80 -j RETURN",
			"iptables -w 2 -t mangle -A DNS_MARK -j CONNMARK --set-xmark 0x40/0x40",
			"iptables -w 2 -t mangle -A DNS_MARK -j CONNMARK --restore-mark --nfmask 0x40 --ctmask 0x40",
			"iptables -w 2 -t mangle -A DNS_MARK -j ACCEPT",
			"ip6tables -w 2 -t mangle -A TP_MARK -p tcp -m tcp --syn -j CONNMARK --set-xmark 0x40/0x40",
			"ip6tables -w 2 -t mangle -A TP_MARK -p udp -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x40/0x40",
			"ip6tables -w 2 -t mangle -A TP_MARK -j CONNMARK --restore-mark --nfmask 0x40 --ctmask 0x40",
			"ip6tables -w 2 -t mangle -A DNS_MARK -m mark --mark 0x80/0x80 -j RETURN",
			"ip6tables -w 2 -t mangle -A DNS_MARK -j CONNMARK --set-xmark 0x40/0x40",
			"ip6tables -w 2 -t mangle -A DNS_MARK -j CONNMARK --restore-mark --nfmask 0x40 --ctmask 0x40",
			"ip6tables -w 2 -t mangle -A DNS_MARK -j ACCEPT",
		} {
			if !strings.Contains(rules, want) {
				t.Errorf("missing expected fallback rule %q in:\n%s", want, rules)
			}
		}
		if strings.Contains(rules, "CONNMARK --save-mark") {
			t.Errorf("unexpected CONNMARK --save-mark when CONNMARK fallback is active:\n%s", rules)
		}
	})

	t.Run("fallback enabled with dnsHijack false", func(t *testing.T) {
		legacyUseConnmarkFallback = func(string) bool { return true }
		rules := legacyTproxyRules(t, false)

		if strings.Contains(rules, "-j MARK ") {
			t.Fatalf("fallback rules must not contain -j MARK:\n%s", rules)
		}
		if strings.Contains(rules, "DNS_MARK") {
			t.Fatalf("unexpected DNS_MARK rules when dnsHijack=false:\n%s", rules)
		}
		if !strings.Contains(rules, "iptables -w 2 -t mangle -A TP_MARK -j CONNMARK --restore-mark --nfmask 0x40 --ctmask 0x40") {
			t.Fatalf("missing IPv4 TP_MARK CONNMARK restore rule:\n%s", rules)
		}
	})

	t.Run("fallback disabled keeps standard MARK rules", func(t *testing.T) {
		legacyUseConnmarkFallback = func(string) bool { return false }
		rules := legacyTproxyRules(t, true)

		for _, want := range []string{
			"iptables -w 2 -t mangle -A TP_MARK -p tcp -m tcp --syn -j MARK --set-xmark 0x40/0x40",
			"iptables -w 2 -t mangle -A TP_MARK -j CONNMARK --save-mark",
			"iptables -w 2 -t mangle -A DNS_MARK -j MARK --set-xmark 0x40/0x40",
			"ip6tables -w 2 -t mangle -A TP_MARK -p tcp -m tcp --syn -j MARK --set-xmark 0x40/0x40",
			"ip6tables -w 2 -t mangle -A DNS_MARK -j MARK --set-xmark 0x40/0x40",
		} {
			if !strings.Contains(rules, want) {
				t.Errorf("missing standard rule %q in:\n%s", want, rules)
			}
		}
	})
}

func TestProbeLegacyConnmarkFallbackRealExec(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shell script test requires Linux")
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "iptables.log")
	stateFile := filepath.Join(dir, "chain.state")

	script := `#!/bin/sh
echo "$*" >> "` + logFile + `"
case " $* " in
  *" -N V2_MARK_PROBE "*)
    echo "present" > "` + stateFile + `"
    exit 0
    ;;
  *" -X V2_MARK_PROBE "*)
    rm -f "` + stateFile + `"
    exit 0
    ;;
  *" -F V2_MARK_PROBE "*)
    exit 0
    ;;
  *" -j MARK "*)
    echo "iptables: Invalid argument. Run 'dmesg' for more information." >&2
    exit 1
    ;;
  *" -j CONNMARK "*)
    exit 0
    ;;
esac
exit 0
`
	for _, name := range []string{"iptables", "iptables-legacy", "iptables-nft"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prevWarned := connmarkFallbackWarned.Swap(false)
	t.Cleanup(func() { connmarkFallbackWarned.Store(prevWarned) })

	if !probeLegacyConnmarkFallback("iptables") {
		logBytes, _ := os.ReadFile(logFile)
		t.Fatalf("probeLegacyConnmarkFallback() = false, want true; log:\n%s", string(logBytes))
	}
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("expected temporary probe chain to be cleaned up, stat err=%v", err)
	}
}
