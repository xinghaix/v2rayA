package jwt

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

func setupJWTTestDB(t *testing.T) {
	t.Helper()
	env := conf.GetEnvironmentConfig()
	oldCfg := env.Config
	env.Config = t.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	secretMu.Lock()
	oldSecret, oldPersisted := secret, persisted
	secret = nil
	persisted = false
	secretMu.Unlock()

	t.Cleanup(func() {
		secretMu.Lock()
		secret = oldSecret
		persisted = oldPersisted
		secretMu.Unlock()
		_ = db.Close()
		env.Config = oldCfg
	})
}

func TestRotateSecretPersistsAndRevokesOldTokens(t *testing.T) {
	setupJWTTestDB(t)

	dur := time.Hour
	oldToken, err := MakeJWT(map[string]string{"uname": "admin"}, &dur)
	if err != nil {
		t.Fatalf("MakeJWT: %v", err)
	}
	if !ValidateToken(oldToken) {
		t.Fatal("oldToken should validate before rotation")
	}

	var storedBefore string
	if err := db.Get(secretBucket, secretKey, &storedBefore); err != nil {
		t.Fatalf("db.Get before rotate: %v", err)
	}

	err = RotateSecret(func(tx *sql.Tx) error {
		return db.SetTx(tx, "accounts", "admin", "$2a$10$abcdefghijklmnopqrstuv")
	})
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}

	if ValidateToken(oldToken) {
		t.Fatal("oldToken must be invalid immediately after rotation")
	}

	var storedAfter string
	if err := db.Get(secretBucket, secretKey, &storedAfter); err != nil {
		t.Fatalf("db.Get after rotate: %v", err)
	}
	if storedAfter == storedBefore {
		t.Fatal("expected rotated secret persisted in SQLite to change")
	}
	if raw, err := hex.DecodeString(storedAfter); err != nil || len(raw) != 32 {
		t.Fatalf("persisted secret invalid: len=%d err=%v", len(raw), err)
	}

	// Reload from DB to verify survival across restart.
	secretMu.Lock()
	secret = nil
	persisted = false
	secretMu.Unlock()

	if ValidateToken(oldToken) {
		t.Fatal("oldToken must remain invalid after reload from DB")
	}
	newToken, err := MakeJWT(map[string]string{"uname": "admin"}, &dur)
	if err != nil {
		t.Fatalf("MakeJWT after rotation: %v", err)
	}
	if !ValidateToken(newToken) {
		t.Fatal("newToken should validate after reload")
	}
}

func TestRotateSecretRollsBackOnBeforeCommitError(t *testing.T) {
	setupJWTTestDB(t)

	dur := time.Hour
	tok, err := MakeJWT(map[string]string{"uname": "admin"}, &dur)
	if err != nil {
		t.Fatalf("MakeJWT: %v", err)
	}
	var storedBefore string
	if err := db.Get(secretBucket, secretKey, &storedBefore); err != nil {
		t.Fatalf("db.Get: %v", err)
	}

	sentinel := errors.New("boom")
	if err := RotateSecret(func(tx *sql.Tx) error {
		if err := db.SetTx(tx, "accounts", "admin", "rolled-back"); err != nil {
			return err
		}
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("RotateSecret err = %v, want %v", err, sentinel)
	}

	if !ValidateToken(tok) {
		t.Fatal("token must remain valid after failed RotateSecret")
	}
	var storedAfter string
	if err := db.Get(secretBucket, secretKey, &storedAfter); err != nil {
		t.Fatalf("db.Get after rollback: %v", err)
	}
	if storedAfter != storedBefore {
		t.Fatal("persisted jwtSecret changed despite transaction rollback")
	}
	if db.Exists("accounts", "admin") {
		t.Fatal("beforeCommit write was not rolled back")
	}
}

func TestRotateSecretConcurrentSafe(t *testing.T) {
	setupJWTTestDB(t)

	dur := time.Hour
	tok, err := MakeJWT(map[string]string{"uname": "admin"}, &dur)
	if err != nil {
		t.Fatalf("MakeJWT: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = ValidateToken(tok)
				_, _ = MakeJWT(map[string]string{"uname": "admin"}, &dur)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 5; j++ {
			if err := RotateSecret(nil); err != nil {
				t.Errorf("RotateSecret: %v", err)
			}
		}
	}()
	wg.Wait()
}
