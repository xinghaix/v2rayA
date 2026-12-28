package v2ray

import (
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func TestProcessCloseMarksExpectedStopBeforeCancel(t *testing.T) {
	process := &Process{template: &Template{}}
	process.procCancel = func() {
		if !process.expectedStop.Load() {
			t.Fatal("expected stop must be recorded before canceling the core")
		}
	}

	if err := process.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !process.expectedStop.Load() {
		t.Fatal("Close() did not record the expected stop")
	}
}

func TestLogInfoWriterEmptyWrite(t *testing.T) {
	n, err := (logInfoWriter{}).Write(nil)
	if n != 0 || err != nil {
		t.Fatalf("empty write: n=%d, err=%v", n, err)
	}
}

func TestClassifyCoreLogLevel(t *testing.T) {
	cases := []struct {
		msg  string
		want coreLogSeverity
	}{
		{"[Error] transport/internet/reality: REALITY: received real certificate", coreLogError},
		{"Failed to start: app/proxyman/inbound: listen tcp :20170: bind", coreLogError},
		{"panic: runtime error: invalid memory address", coreLogError},
		{"[dns] loop detected: A example.com. came back from 192.168.2.110:51612", coreLogWarn},
		{"[dns] error: https://8.8.8.8/dns-query api.telegram.org.: closed pipe", coreLogWarn},
		{"[dns module] warning: bootstrap resolution failed for dns.pub", coreLogWarn},
		{"[Warning] v2raya-core: skipped invalid outbound with tag proxy-2: bad pbk", coreLogWarn},
		{"[Warning] core: Xray 26.10.31 started", coreLogInfo},
		{"[Warning] app/observatory/burst: error ping http://www.gstatic.com/generate_204", coreLogInfo},
		{"[Warning] common/errors: The feature Trojan is deprecated", coreLogInfo},
		{"[dns] error handling query A api.telegram.org.: upstream error", coreLogInfo},
		{"V2RAYA_CORE 2.5.18-10 (based on xray-core 26.10.31)", coreLogInfo},
	}
	for _, tc := range cases {
		if got := classifyCoreLogLevel(tc.msg); got != tc.want {
			t.Errorf("classifyCoreLogLevel(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}

	// Verify real core errors & DNS warnings survive default "warn" log level while routine info/burst lines do not.
	log.InitLog("console", "", "warn", 1, true, false)
	_, start := log.ReadMemory(0)
	sample := strings.Join([]string{
		"2026/12/28 11:00:00 [Warning] core: Xray 26.10.31 started",
		"2026/12/28 11:00:01 [Warning] app/observatory/burst: error ping http://www.gstatic.com/generate_204",
		"2026/12/28 11:00:02 [dns] loop detected: A example.com. came back",
		"2026/12/28 11:00:03 [Error] transport/internet/reality: handshake failed",
	}, "\n") + "\n"
	if _, err := (logInfoWriter{}).Write([]byte(sample)); err != nil {
		t.Fatal(err)
	}
	log.Log.Flush()
	data, _ := log.ReadMemory(start)
	out := string(data)
	if strings.Contains(out, "Xray 26.10.31 started") || strings.Contains(out, "app/observatory/burst") {
		t.Fatalf("routine core lines leaked at warn level:\n%s", out)
	}
	if !strings.Contains(out, "[W]") || !strings.Contains(out, "[dns] loop detected:") {
		t.Fatalf("expected DNS loop warning at warn level:\n%s", out)
	}
	if !strings.Contains(out, "[E]") || !strings.Contains(out, "handshake failed") {
		t.Fatalf("expected core [Error] at warn level:\n%s", out)
	}
}

