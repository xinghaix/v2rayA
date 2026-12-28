package configure

import "testing"

func TestMemoryModeResolutionValidationAndGCPercent(t *testing.T) {
	if got := ResolveMemoryMode(nil); got != MemoryModeDefault {
		t.Fatalf("ResolveMemoryMode(nil) = %q, want %q", got, MemoryModeDefault)
	}
	for _, tc := range []struct {
		mode         MemoryMode
		wantResolved MemoryMode
		wantValid    bool
		wantGC       int
		wantOverride bool
	}{
		{"", MemoryModeDefault, true, 0, false},
		{MemoryModeDefault, MemoryModeDefault, true, 0, false},
		{MemoryModeBalanced, MemoryModeBalanced, true, 50, true},
		{MemoryModeLowMemory, MemoryModeLowMemory, true, 25, true},
		{MemoryMode("turbo"), MemoryModeDefault, false, 0, false},
	} {
		if got := ResolveMemoryMode(&Setting{MemoryMode: tc.mode}); got != tc.wantResolved {
			t.Errorf("ResolveMemoryMode(%q) = %q, want %q", tc.mode, got, tc.wantResolved)
		}
		err := ValidateMemoryMode(tc.mode)
		if (err == nil) != tc.wantValid {
			t.Errorf("ValidateMemoryMode(%q) err=%v, wantValid=%v", tc.mode, err, tc.wantValid)
		}
		gc, override := MemoryModeGCPercent(tc.mode)
		if gc != tc.wantGC || override != tc.wantOverride {
			t.Errorf("MemoryModeGCPercent(%q) = (%d, %v), want (%d, %v)", tc.mode, gc, override, tc.wantGC, tc.wantOverride)
		}
	}

	if got := NewSetting().MemoryMode; got != MemoryModeDefault {
		t.Fatalf("NewSetting().MemoryMode = %q, want %q", got, MemoryModeDefault)
	}
}
