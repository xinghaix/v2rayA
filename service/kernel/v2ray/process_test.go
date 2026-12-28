package v2ray

import (
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/db/configure"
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

func TestBuildCoreEnvMemoryMode(t *testing.T) {
	base := []string{"PATH=/usr/bin", "GOGC=80", "XRAY_LOCATION_ASSET=/old"}
	find := func(env []string, prefix string) (vals []string) {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				vals = append(vals, e)
			}
		}
		return vals
	}

	// Default mode preserves user-supplied GOGC=80.
	defEnv := buildCoreEnv(base, "/etc/v2raya", configure.MemoryModeDefault, 4096, true)
	if got := find(defEnv, "GOGC="); len(got) != 1 || got[0] != "GOGC=80" {
		t.Fatalf("default mode GOGC = %v, want [GOGC=80]", got)
	}
	if got := find(defEnv, "XRAY_LOCATION_ASSET="); len(got) != 1 || got[0] != "XRAY_LOCATION_ASSET=/etc/v2raya" {
		t.Fatalf("XRAY_LOCATION_ASSET = %v", got)
	}

	// Balanced mode overrides inherited GOGC with GOGC=50.
	balEnv := buildCoreEnv(base, "/etc/v2raya", configure.MemoryModeBalanced, 4096, true)
	if got := find(balEnv, "GOGC="); len(got) != 1 || got[0] != "GOGC=50" {
		t.Fatalf("balanced mode GOGC = %v, want [GOGC=50]", got)
	}

	// Low-memory mode overrides inherited GOGC with GOGC=25.
	lowEnv := buildCoreEnv(base, "/etc/v2raya", configure.MemoryModeLowMemory, 1024, true)
	if got := find(lowEnv, "GOGC="); len(got) != 1 || got[0] != "GOGC=25" {
		t.Fatalf("low_memory mode GOGC = %v, want [GOGC=25]", got)
	}
	if got := find(lowEnv, "V2RAY_CONF_GEOLOADER="); len(got) != 1 || got[0] != "V2RAY_CONF_GEOLOADER=memconservative" {
		t.Fatalf("low-RAM geoloader env = %v", got)
	}
}

