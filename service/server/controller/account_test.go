package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/pkg/server/jwt"
	"github.com/v2rayA/v2rayA/server/service"
)

func TestPostLoginBindsBodyBeforeTakingSemaphore(t *testing.T) {
	previous := loginSessions
	loginSessions = make(chan interface{}, 1)
	t.Cleanup(func() { loginSessions = previous })
	loginSessions <- nil

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/login", nil)
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Request.ContentLength = 10
	done := make(chan struct{})
	go func() {
		PostLogin(ctx)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		<-loginSessions
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatal("invalid body waited for the login semaphore")
	}
	if recorder.Code < 400 || recorder.Code >= 500 {
		t.Fatalf("status = %d, want 4xx", recorder.Code)
	}
	select {
	case <-loginSessions:
	default:
		t.Fatal("invalid body acquired the login semaphore")
	}
	select {
	case loginSessions <- nil:
		<-loginSessions
	default:
		t.Fatal("login semaphore is not free")
	}
}

func TestPutPasswordBindsBodyBeforeTakingSemaphore(t *testing.T) {
	previous := loginSessions
	loginSessions = make(chan interface{}, 1)
	t.Cleanup(func() { loginSessions = previous })
	loginSessions <- nil

	oversized := `{"currentPassword":"` + strings.Repeat("a", 5000) + `","newPassword":"new-password"}`
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Set("Name", "admin")
	ctx.Request = httptest.NewRequest(http.MethodPut, "/api/password", strings.NewReader(oversized))
	ctx.Request.Header.Set("Content-Type", "application/json")

	done := make(chan struct{})
	go func() {
		PutPassword(ctx)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		<-loginSessions
		<-done
		t.Fatal("oversized body waited for the auth semaphore")
	}
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
	<-loginSessions
}

func TestPutPasswordAuthFlowNoCacheAndWebSocketDisconnect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	env := conf.GetEnvironmentConfig()
	oldCfg := env.Config
	env.Config = t.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	if err := jwt.RotateSecret(nil); err != nil {
		t.Fatalf("jwt.RotateSecret: %v", err)
	}
	oldDelay := passwordThrottleDelay
	passwordThrottleDelay = 0
	t.Cleanup(func() {
		passwordThrottleDelay = oldDelay
		_ = db.Close()
		env.Config = oldCfg
	})

	tok, err := service.Register("admin", "initial-pass")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	r := gin.New()
	r.POST("/api/login", PostLogin)
	auth := r.Group("/api", jwt.JWTAuth(false))
	auth.PUT("/password", PutPassword)
	auth.GET("/message", WsMessage)
	auth.GET("/ping", func(c *gin.Context) {
		common.ResponseSuccess(c, gin.H{"user": c.GetString("Name")})
	})

	doPut := func(token, reqID string, payload any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPut, "/api/password", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if reqID != "" {
			req.Header.Set(common.RequestIdHeader, reqID)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// 1. Unauthenticated request -> 401
	code, _ := doPut("", "req-unauth", map[string]string{
		"currentPassword": "initial-pass",
		"newPassword":     "updated-pass",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", code)
	}

	// 2. Wrong current password -> 200 FAIL WRONG_PASSWORD, never cached in RespCache
	code, body := doPut(tok, "req-wrong", map[string]string{
		"currentPassword": "wrong-pass",
		"newPassword":     "updated-pass",
	})
	if code != http.StatusOK || body["errorCode"] != "WRONG_PASSWORD" {
		t.Fatalf("wrong password response: status=%d body=%v", code, body)
	}
	if _, cached := common.RespCache.Get("req-wrong"); cached {
		t.Fatal("failed PutPassword response must not be cached in RespCache")
	}

	// 3. Same password -> 200 FAIL SAME_PASSWORD, never cached
	code, body = doPut(tok, "req-same", map[string]string{
		"currentPassword": "initial-pass",
		"newPassword":     "initial-pass",
	})
	if code != http.StatusOK || body["errorCode"] != "SAME_PASSWORD" {
		t.Fatalf("same password response: status=%d body=%v", code, body)
	}
	if _, cached := common.RespCache.Get("req-same"); cached {
		t.Fatal("same-password response must not be cached in RespCache")
	}

	// 4. Open a real WebSocket via WsMessage and seed RespCache from another call.
	ts := httptest.NewServer(r)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/message?Authorization=" + tok
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer wsConn.Close()
	wsClosed := make(chan error, 1)
	go func() {
		_, _, readErr := wsConn.ReadMessage()
		wsClosed <- readErr
	}()

	common.RespCache.Add("other-session-req", common.Resp{Status: http.StatusOK, Body: gin.H{"code": common.SUCCESS}})

	// 5. Valid password change -> 200 SUCCESS, response NOT cached, old RespCache purged, WS closed, old token revoked
	code, body = doPut(tok, "req-ok", map[string]string{
		"currentPassword": "initial-pass",
		"newPassword":     "updated-pass",
	})
	if code != http.StatusOK || body["code"] != common.SUCCESS {
		t.Fatalf("success response: status=%d body=%v", code, body)
	}
	if _, cached := common.RespCache.Get("req-ok"); cached {
		t.Fatal("PutPassword success response must not be cached in RespCache")
	}
	if _, cached := common.RespCache.Get("other-session-req"); cached {
		t.Fatal("prior RespCache entries must be purged on password change")
	}

	select {
	case readErr := <-wsClosed:
		if !websocket.IsCloseError(readErr, service.WsCloseSessionRevoked) {
			t.Fatalf("WebSocket close err = %v, want close code %d", readErr, service.WsCloseSessionRevoked)
		}
	case <-time.After(time.Second):
		t.Fatal("WebSocket was not disconnected after PutPassword")
	}

	// 6. Old token now receives 401 on authenticated endpoints and WebSocket reconnect.
	pingReq := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	pingReq.Header.Set("Authorization", "Bearer "+tok)
	pingRec := httptest.NewRecorder()
	r.ServeHTTP(pingRec, pingReq)
	if pingRec.Code != http.StatusUnauthorized {
		t.Fatalf("old token status = %d, want 401", pingRec.Code)
	}
	if _, resp, err := websocket.DefaultDialer.Dial(wsURL, nil); err == nil || (resp != nil && resp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("old token WS reconnect should fail with 401, got err=%v resp=%v", err, resp)
	}

	// 7. New password works for login and subsequent authenticated requests.
	newTok, err := service.Login("admin", "updated-pass")
	if err != nil {
		t.Fatalf("Login with new password: %v", err)
	}
	pingReq2 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	pingReq2.Header.Set("Authorization", "Bearer "+newTok)
	pingRec2 := httptest.NewRecorder()
	r.ServeHTTP(pingRec2, pingReq2)
	if pingRec2.Code != http.StatusOK {
		t.Fatalf("new token status = %d, want 200", pingRec2.Code)
	}
}
