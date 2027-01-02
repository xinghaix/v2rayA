package router

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

const apiGzipMinBytes = 1024

var apiGzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

func acceptsGzip(r *http.Request) bool {
	ae := r.Header.Get("Accept-Encoding")
	if ae == "" {
		return false
	}
	return strings.Contains(strings.ToLower(ae), "gzip")
}

func isCompressibleContentType(ct string) bool {
	if ct == "" {
		return true
	}
	ct = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	return strings.HasPrefix(ct, "application/json") ||
		strings.HasPrefix(ct, "text/") ||
		ct == "application/javascript" ||
		ct == "application/xml" ||
		ct == "image/svg+xml"
}

// apiGzip compresses API JSON/text payloads >= 1 KiB using a pooled BestSpeed
// gzip writer while leaving WebSocket upgrades and small/binary responses untouched.
func apiGzip() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodHead ||
			c.Request.Header.Get("Upgrade") != "" ||
			!acceptsGzip(c.Request) {
			c.Next()
			return
		}
		orig := c.Writer
		gw := &bufferedGzipWriter{
			ResponseWriter: orig,
			status:         http.StatusOK,
		}
		c.Writer = gw
		defer func() {
			gw.finish()
			c.Writer = orig
		}()
		c.Next()
	}
}

type bufferedGzipWriter struct {
	gin.ResponseWriter
	status      int
	wroteHeader bool
	decided     bool
	useGzip     bool
	gz          *gzip.Writer
	buf         []byte
}

func (w *bufferedGzipWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
	if code < 200 || code == http.StatusNoContent || code == http.StatusNotModified {
		w.decided = true
		w.useGzip = false
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *bufferedGzipWriter) WriteHeaderNow() {
	if !w.wroteHeader {
		w.WriteHeader(w.status)
	}
	if !w.decided {
		w.commitMode(false)
	}
	w.ResponseWriter.WriteHeaderNow()
}

func (w *bufferedGzipWriter) commitMode(compress bool) {
	if w.decided {
		return
	}
	w.decided = true
	hdr := w.Header()
	if compress &&
		hdr.Get("Content-Encoding") == "" &&
		isCompressibleContentType(hdr.Get("Content-Type")) {
		w.useGzip = true
		hdr.Del("Content-Length")
		hdr.Set("Content-Encoding", "gzip")
		hdr.Add("Vary", "Accept-Encoding")
		w.ResponseWriter.WriteHeader(w.status)
		gz := apiGzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(w.ResponseWriter)
		w.gz = gz
		if len(w.buf) > 0 {
			_, _ = w.gz.Write(w.buf)
			w.buf = nil
		}
		return
	}
	w.useGzip = false
	if w.wroteHeader {
		w.ResponseWriter.WriteHeader(w.status)
	}
	if len(w.buf) > 0 {
		_, _ = w.ResponseWriter.Write(w.buf)
		w.buf = nil
	}
}

func (w *bufferedGzipWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	if w.decided {
		if w.useGzip {
			return w.gz.Write(p)
		}
		return w.ResponseWriter.Write(p)
	}
	if len(w.buf)+len(p) < apiGzipMinBytes {
		w.buf = append(w.buf, p...)
		return len(p), nil
	}
	w.commitMode(true)
	if w.useGzip {
		return w.gz.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *bufferedGzipWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *bufferedGzipWriter) Flush() {
	if !w.decided {
		w.commitMode(len(w.buf) >= apiGzipMinBytes)
	}
	if w.useGzip && w.gz != nil {
		_ = w.gz.Flush()
	}
	w.ResponseWriter.Flush()
}

func (w *bufferedGzipWriter) finish() {
	if !w.decided {
		if len(w.buf) > 0 || w.wroteHeader {
			w.commitMode(len(w.buf) >= apiGzipMinBytes)
		}
	}
	if w.gz != nil {
		_ = w.gz.Close()
		w.gz.Reset(io.Discard)
		apiGzipWriterPool.Put(w.gz)
		w.gz = nil
	}
}
