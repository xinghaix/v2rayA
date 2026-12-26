package log

import (
	"strings"
	"testing"
)

func BenchmarkMemoryWriterWarm4MiB(b *testing.B) {
	w := &memoryWriter{max: memoryLogCapacity}
	msg := newMsg(strings.Repeat("proxy-access-log-entry-", 4)) // ~92B payload -> ~120B formatted line
	// Warm buffer to capacity (4 MiB).
	for len(w.buf) < w.max-256 {
		_ = w.WriteMsg(msg)
	}
	for i := 0; i < 10; i++ {
		_ = w.WriteMsg(msg)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = w.WriteMsg(msg)
	}
}
