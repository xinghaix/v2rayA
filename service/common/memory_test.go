package common

import (
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func allocateTransientBurst() {
	chunks := make([][]byte, 256)
	for i := range chunks {
		b := make([]byte, 64*1024)
		b[0] = byte(i)
		b[len(b)-1] = byte(i)
		chunks[i] = b
	}
	runtime.KeepAlive(chunks)
}

func TestFreeOSMemoryReclamationMatchesDoubleGC(t *testing.T) {
	prevGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prevGC)

	measure := func(label string, fn func()) (dur time.Duration, gcDelta uint32, heapAlloc, heapReleased uint64) {
		debug.FreeOSMemory()
		allocateTransientBurst()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		fn()
		dur = time.Since(start)
		runtime.ReadMemStats(&after)
		t.Logf("%s: dur=%v numGC+=%d HeapAlloc=%d KiB HeapIdle=%d KiB HeapReleased=%d KiB",
			label, dur, after.NumGC-before.NumGC, after.HeapAlloc/1024, after.HeapIdle/1024, after.HeapReleased/1024)
		return dur, after.NumGC - before.NumGC, after.HeapAlloc, after.HeapReleased
	}

	_, gcDouble, allocDouble, relDouble := measure("GC+FreeOSMemory", func() {
		runtime.GC()
		debug.FreeOSMemory()
	})
	_, gcSingle, allocSingle, relSingle := measure("FreeOSMemoryOnly", func() {
		debug.FreeOSMemory()
	})

	if gcDouble < 2 {
		t.Fatalf("GC+FreeOSMemory ran %d GC cycles, want >= 2", gcDouble)
	}
	if gcSingle < 1 || gcSingle >= gcDouble {
		t.Fatalf("FreeOSMemoryOnly ran %d GC cycles vs double %d", gcSingle, gcDouble)
	}
	if allocSingle > allocDouble+256*1024 {
		t.Fatalf("FreeOSMemoryOnly retained more HeapAlloc (%d KiB) than GC+FreeOSMemory (%d KiB)", allocSingle/1024, allocDouble/1024)
	}
	_ = relDouble
	_ = relSingle
}

func BenchmarkDoubleGCAndFreeOSMemory(b *testing.B) {
	for i := 0; i < b.N; i++ {
		allocateTransientBurst()
		runtime.GC()
		debug.FreeOSMemory()
	}
}

func BenchmarkFreeOSMemoryOnly(b *testing.B) {
	for i := 0; i < b.N; i++ {
		allocateTransientBurst()
		debug.FreeOSMemory()
	}
}
