package configure

import "fmt"

// ResolveMemoryMode maps a stored setting onto a recognized MemoryMode.
// Absent or unrecognized values fall back safely to default (standard Go GC).
func ResolveMemoryMode(setting *Setting) MemoryMode {
	if setting == nil {
		return MemoryModeDefault
	}
	switch setting.MemoryMode {
	case MemoryModeDefault, "":
		return MemoryModeDefault
	case MemoryModeBalanced:
		return MemoryModeBalanced
	case MemoryModeLowMemory:
		return MemoryModeLowMemory
	default:
		return MemoryModeDefault
	}
}

// ValidateMemoryMode rejects values this build does not understand.
// An empty value is accepted and normalized to default for older clients.
func ValidateMemoryMode(mode MemoryMode) error {
	switch mode {
	case "", MemoryModeDefault, MemoryModeBalanced, MemoryModeLowMemory:
		return nil
	}
	return fmt.Errorf("unknown memoryMode %q; use default, balanced or low_memory", string(mode))
}

// MemoryModeGCPercent returns the target Go GOGC percentage for mode and
// whether it overrides the process/environment default.
//
// In default mode (override=false), v2rayA restores its startup GOGC and passes
// the parent environment unmodified to v2raya_core so user-provided GOGC env
// vars remain respected.
func MemoryModeGCPercent(mode MemoryMode) (gcPercent int, override bool) {
	switch mode {
	case MemoryModeBalanced:
		return 50, true
	case MemoryModeLowMemory:
		return 25, true
	default:
		return 0, false
	}
}
