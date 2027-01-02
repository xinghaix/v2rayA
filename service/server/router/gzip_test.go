package router

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
)

func TestApiGzipCompressesLargeJSONAndSkipsSmallOrUpgrades(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(apiGzip())
	r.GET("/small", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	r.GET("/large", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"payload": strings.Repeat("v2raya-performance-", 200)})
	})
	r.GET("/upgrade", func(c *gin.Context) {
		c.String(http.StatusOK, strings.Repeat("x", 4096))
	})

	// Small response stays uncompressed.
	reqSmall := httptest.NewRequest(http.MethodGet, "/small", nil)
	reqSmall.Header.Set("Accept-Encoding", "gzip")
	recSmall := httptest.NewRecorder()
	r.ServeHTTP(recSmall, reqSmall)
	if recSmall.Code != http.StatusOK {
		t.Fatalf("small status=%d", recSmall.Code)
	}
	if ce := recSmall.Header().Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected small response uncompressed, got Content-Encoding=%q", ce)
	}

	// Large JSON response is gzipped and decompresses cleanly.
	reqLarge := httptest.NewRequest(http.MethodGet, "/large", nil)
	reqLarge.Header.Set("Accept-Encoding", "gzip, deflate")
	recLarge := httptest.NewRecorder()
	r.ServeHTTP(recLarge, reqLarge)
	if recLarge.Code != http.StatusOK {
		t.Fatalf("large status=%d", recLarge.Code)
	}
	if ce := recLarge.Header().Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("expected Content-Encoding=gzip, got %q", ce)
	}
	if vary := recLarge.Header().Get("Vary"); !strings.Contains(vary, "Accept-Encoding") {
		t.Fatalf("expected Vary: Accept-Encoding, got %q", vary)
	}
	zr, err := gzip.NewReader(recLarge.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("gunzip read: %v", err)
	}
	if !strings.Contains(string(raw), "v2raya-performance-") {
		t.Fatalf("unexpected gunzipped body: %q", string(raw[:min(len(raw), 64)]))
	}

	// WebSocket Upgrade requests bypass gzip wrapper completely.
	reqUpgrade := httptest.NewRequest(http.MethodGet, "/upgrade", nil)
	reqUpgrade.Header.Set("Accept-Encoding", "gzip")
	reqUpgrade.Header.Set("Upgrade", "websocket")
	recUpgrade := httptest.NewRecorder()
	r.ServeHTTP(recUpgrade, reqUpgrade)
	if ce := recUpgrade.Header().Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected Upgrade request uncompressed, got %q", ce)
	}
}

func TestReqCacheMutationsOnlyBypassesGETRespCache(t *testing.T) {
	gin.SetMode(gin.TestMode)
	common.RespCache.Purge()
	r := gin.New()
	r.Use(reqCacheMutationsOnly)
	getCalls := 0
	postCalls := 0
	r.GET("/touch", func(c *gin.Context) {
		getCalls++
		common.ResponseSuccess(c, gin.H{"n": getCalls})
	})
	r.POST("/mutate", func(c *gin.Context) {
		postCalls++
		common.ResponseSuccess(c, gin.H{"n": postCalls})
	})

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/touch", nil)
		req.Header.Set(common.RequestIdHeader, "same-get-id")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
	}
	if getCalls != 2 {
		t.Fatalf("expected GET to bypass ReqCache/RespCache, got %d calls", getCalls)
	}
	if _, ok := common.GetRespCache("same-get-id"); ok {
		t.Fatal("GET response must not be stored in RespCache")
	}

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mutate", nil)
		req.Header.Set(common.RequestIdHeader, "same-post-id")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
	}
	if postCalls != 1 {
		t.Fatalf("expected POST retry with same request ID to replay once, got %d calls", postCalls)
	}
	if _, ok := common.GetRespCache("same-post-id"); !ok {
		t.Fatal("expected POST response cached in RespCache within TTL")
	}
	common.RespCache.Purge()
}
