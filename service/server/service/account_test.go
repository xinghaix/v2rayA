package service

import (
	"crypto/md5"
	"crypto/sha512"
	"errors"
	"fmt"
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
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/pkg/server/jwt"
)

func setupAccountServiceTestDB(t *testing.T) {
	t.Helper()
	env := conf.GetEnvironmentConfig()
	old := env.Config
	env.Config = t.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	if err := jwt.RotateSecret(nil); err != nil {
		t.Fatalf("jwt.RotateSecret: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		env.Config = old
	})
}

func TestLoginTokenSuppliesIdentity(t *testing.T) {
	setupAccountServiceTestDB(t)
	token, err := Register("claim-test", "test-password")
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.Use(jwt.JWTAuth(false))
	r.GET("/", func(c *gin.Context) { c.String(http.StatusOK, c.GetString("Name")) })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	r.ServeHTTP(response, req)
	if response.Code != http.StatusOK || response.Body.String() != "claim-test" {
		t.Fatalf("identity response: %d %q", response.Code, response.Body.String())
	}
}

func TestChangePasswordValidationAndRevocation(t *testing.T) {
	setupAccountServiceTestDB(t)
	oldToken, err := Register("admin", "old-pass-123")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	assertCodedErr := func(err error, wantCode string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected coded error %s, got nil", wantCode)
		}
		var coded *common.CodedError
		if !errors.As(err, &coded) || coded.Code != wantCode {
			t.Fatalf("err = %v, want code %s", err, wantCode)
		}
	}

	assertCodedErr(ChangePassword("", "old-pass-123", "new-pass-456"), "SESSION_INVALID")
	assertCodedErr(ChangePassword("ghost", "old-pass-123", "new-pass-456"), "SESSION_INVALID")
	assertCodedErr(ChangePassword("admin", "old-pass-123", "short"), "INVALID_PASSWORD_LENGTH")
	assertCodedErr(ChangePassword("admin", "old-pass-123", strings.Repeat("x", 33)), "INVALID_PASSWORD_LENGTH")
	assertCodedErr(ChangePassword("admin", "wrong-pass", "new-pass-456"), "WRONG_PASSWORD")
	assertCodedErr(ChangePassword("admin", "old-pass-123", "old-pass-123"), "SAME_PASSWORD")

	// Failed attempts must not revoke the active token.
	if !jwt.ValidateToken(oldToken) {
		t.Fatal("oldToken should remain valid after failed ChangePassword attempts")
	}

	// Seed RespCache and attach a live WebSocket handler to confirm both are cleared/closed.
	common.RespCache.Add("stale-req-id", common.Resp{Status: http.StatusOK, Body: gin.H{"code": common.SUCCESS}})
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	readDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		h := NewMessageHandler(conn)
		go func() {
			defer close(readDone)
			h.Read()
		}()
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	defer clientConn.Close()
	clientReadErr := make(chan error, 1)
	go func() {
		_, _, err := clientConn.ReadMessage()
		clientReadErr <- err
	}()

	// Wait briefly until handler registers.
	deadline := time.Now().Add(time.Second)
	for {
		activeMessageHandlersMu.Lock()
		n := len(activeMessageHandlers)
		activeMessageHandlersMu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := ChangePassword("admin", "old-pass-123", "new-pass-456"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}

	if jwt.ValidateToken(oldToken) {
		t.Fatal("oldToken must be invalid after password change")
	}
	if _, ok := common.RespCache.Get("stale-req-id"); ok {
		t.Fatal("RespCache must be purged after password change")
	}

	select {
	case <-readDone:
	case <-time.After(time.Second):
		t.Fatal("active WebSocket handler was not closed after password change")
	}
	select {
	case err := <-clientReadErr:
		var closeErr *websocket.CloseError
		if !errors.As(err, &closeErr) || closeErr.Code != WsCloseSessionRevoked {
			t.Fatalf("client close err = %v, want close code %d", err, WsCloseSessionRevoked)
		}
	case <-time.After(time.Second):
		t.Fatal("client WebSocket did not receive close frame")
	}

	if _, err := Login("admin", "old-pass-123"); err == nil {
		t.Fatal("old password must no longer authenticate")
	}
	newToken, err := Login("admin", "new-pass-456")
	if err != nil {
		t.Fatalf("Login with new password: %v", err)
	}
	if !jwt.ValidateToken(newToken) {
		t.Fatal("newToken must validate")
	}
}

func TestChangePasswordUpgradesLegacyMD5AndCleansUnprefixedKey(t *testing.T) {
	setupAccountServiceTestDB(t)
	shaed := sha512.Sum512_256([]byte("legacy-123"))
	legacyHash := fmt.Sprintf("%x", md5.Sum(shaed[:]))

	// Insert legacy unprefixed key directly in system_config.
	if _, err := db.GetDB().Exec(
		"INSERT INTO system_config (key, value) VALUES (?, ?)",
		"legacyadmin",
		fmt.Sprintf("%q", legacyHash),
	); err != nil {
		t.Fatalf("insert legacy account: %v", err)
	}

	if err := ChangePassword("legacyadmin", "legacy-123", "modern-456"); err != nil {
		t.Fatalf("ChangePassword on legacy account: %v", err)
	}

	stored, err := configure.GetPasswordOfAccount("legacyadmin")
	if err != nil {
		t.Fatalf("GetPasswordOfAccount: %v", err)
	}
	if !strings.HasPrefix(stored, "$2a$") && !strings.HasPrefix(stored, "$2b$") && !strings.HasPrefix(stored, "$2y$") {
		t.Fatalf("expected upgraded bcrypt hash, got %q", stored)
	}

	var legacyCount int
	if err := db.GetDB().QueryRow("SELECT COUNT(*) FROM system_config WHERE key = ?", "legacyadmin").Scan(&legacyCount); err != nil {
		t.Fatalf("query legacy key count: %v", err)
	}
	if legacyCount != 0 {
		t.Fatalf("expected legacy unprefixed key to be deleted, found %d", legacyCount)
	}
}
