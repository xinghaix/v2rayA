package controller

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/server/service"
)

func currentGCPercent() int {
	p := debug.SetGCPercent(-1)
	debug.SetGCPercent(p)
	return p
}

func TestPutSettingMemoryModeAppliesAndValidates(t *testing.T) {
	resetSetting(t)
	origGC := currentGCPercent()
	t.Cleanup(func() {
		debug.SetGCPercent(origGC)
	})

	// Reject unknown memoryMode with FAIL/BAD_REQUEST without mutating stored setting or runtime GC.
	rec := putSettingBody(t, `{"memoryMode":"aggressive"}`)
	if code, _ := codeOf(t, rec); code != common.FAIL || !strings.Contains(rec.Body.String(), `"BAD_REQUEST"`) {
		t.Fatalf("expected FAIL/BAD_REQUEST for invalid memoryMode, got %s", rec.Body.String())
	}
	if got := configure.GetSettingNotNil().MemoryMode; got != configure.MemoryModeDefault {
		t.Fatalf("invalid memoryMode mutated stored setting to %q", got)
	}
	if got := currentGCPercent(); got != origGC {
		t.Fatalf("invalid memoryMode mutated runtime GOGC from %d to %d", origGC, got)
	}

	// Switch to balanced -> persists and sets service GOGC=50.
	rec = putSettingBody(t, `{"memoryMode":"balanced"}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("PUT balanced failed: %s", rec.Body.String())
	}
	if got := configure.GetSettingNotNil().MemoryMode; got != configure.MemoryModeBalanced {
		t.Fatalf("stored memoryMode = %q, want balanced", got)
	}
	if got := currentGCPercent(); got != 50 {
		t.Fatalf("runtime GOGC after balanced = %d, want 50", got)
	}

	// Switch to low_memory -> persists and sets service GOGC=25.
	rec = putSettingBody(t, `{"memoryMode":"low_memory"}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("PUT low_memory failed: %s", rec.Body.String())
	}
	if got := configure.GetSettingNotNil().MemoryMode; got != configure.MemoryModeLowMemory {
		t.Fatalf("stored memoryMode = %q, want low_memory", got)
	}
	if got := currentGCPercent(); got != 25 {
		t.Fatalf("runtime GOGC after low_memory = %d, want 25", got)
	}

	// Switch back to default -> restores startup GOGC.
	rec = putSettingBody(t, `{"memoryMode":"default"}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("PUT default failed: %s", rec.Body.String())
	}
	if got := configure.GetSettingNotNil().MemoryMode; got != configure.MemoryModeDefault {
		t.Fatalf("stored memoryMode = %q, want default", got)
	}
	if got := currentGCPercent(); got != common.StartupGCPercent() {
		t.Fatalf("runtime GOGC after default = %d, want startup %d", got, common.StartupGCPercent())
	}

	// Direct service helper returns target GC percent cleanly.
	if got := service.ApplyServiceMemoryMode(configure.MemoryModeBalanced); got != 50 {
		t.Fatalf("ApplyServiceMemoryMode(balanced) = %d, want 50", got)
	}
}
