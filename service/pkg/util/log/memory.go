package log

import (
	"bytes"
	"sync"

	"github.com/v2rayA/beego/v2/logs"
)

// memoryWriter keeps the most recent log output in memory so the web log
// viewer has something to show when v2rayA runs without --log-file — the
// Windows service and every "log to console" setup. It used to answer
// "log printed to console, please see log in console", which a service user
// cannot do.
type memoryWriter struct {
	mu      sync.Mutex
	backing []byte
	buf     []byte
	max     int
	base    int64 // absolute offset of buf[0] in the stream of everything written
}

const (
	memoryLogCapacity        = 4 << 20  // 4 MiB, tens of thousands of lines
	memoryLogInitialCapacity = 64 << 10 // grow lazily from 64 KiB until needed
)

var memory = &memoryWriter{max: memoryLogCapacity}

func init() {
	logs.Register("memory", func() logs.Logger { return memory })
}

func (w *memoryWriter) Init(string) error              { return nil }
func (w *memoryWriter) Destroy()                       {}
func (w *memoryWriter) Flush()                         {}
func (w *memoryWriter) SetFormatter(logs.LogFormatter) {}

// ResetMemory drops the in-memory log tail and releases its backing slice.
func ResetMemory() {
	memory.mu.Lock()
	memory.backing = nil
	memory.buf = nil
	memory.base = 0
	memory.mu.Unlock()
}

// WriteMsg renders the line the way the file adapter does, so the viewer
// sees the same text whichever source it reads.
func (w *memoryWriter) WriteMsg(lm *logs.LogMsg) error {
	msg := lm.OldStyleFormat()
	needed := 23 + 1 + len(msg) + 1 // "2006/01/02 15:04:05.000" + ' ' + msg + '\n'
	w.mu.Lock()
	defer w.mu.Unlock()
	if cap(w.buf)-len(w.buf) < needed {
		slack := max(w.max/4, 4096)
		fullCap := max(w.max+slack, len(w.buf)+needed)
		if cap(w.backing) >= fullCap && cap(w.backing) <= 2*fullCap {
			n := copy(w.backing, w.buf)
			w.buf = w.backing[:n]
		} else {
			req := len(w.buf) + needed
			targetCap := max(cap(w.buf)*2, min(memoryLogInitialCapacity, fullCap))
			if targetCap < req {
				targetCap = req
			}
			if targetCap > fullCap {
				targetCap = fullCap
			}
			nb := make([]byte, len(w.buf), targetCap)
			copy(nb, w.buf)
			w.backing = nb[:cap(nb)]
			w.buf = nb
		}
	}
	w.buf = lm.When.AppendFormat(w.buf, "2006/01/02 15:04:05.000")
	w.buf = append(w.buf, ' ')
	w.buf = append(w.buf, msg...)
	w.buf = append(w.buf, '\n')
	if len(w.buf) > w.max {
		// Drop whole lines from the front until the buffer fits again.
		cut := len(w.buf) - w.max
		if nl := bytes.IndexByte(w.buf[cut:], '\n'); nl >= 0 {
			cut += nl + 1
		}
		w.base += int64(cut)
		w.buf = w.buf[cut:]
	}
	return nil
}

// ReadMemory returns the buffered log from absolute offset skip, or from the
// oldest line still held when skip is older than that, together with the
// offset the returned data starts at.
func ReadMemory(skip int64) (data []byte, start int64) {
	memory.mu.Lock()
	defer memory.mu.Unlock()
	end := memory.base + int64(len(memory.buf))
	switch {
	case skip < memory.base:
		start = memory.base
	case skip > end:
		start = end
	default:
		start = skip
	}
	return append([]byte(nil), memory.buf[start-memory.base:]...), start
}
