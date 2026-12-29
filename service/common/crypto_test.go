package common

import (
	"crypto/md5"
	"crypto/sha512"
	"fmt"
	"strings"
	"testing"
)

func TestHashPasswordAndCheckPassword(t *testing.T) {
	hash, err := HashPassword("s3cret-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !isBcryptHash(hash) {
		t.Fatalf("expected bcrypt hash, got %q", hash)
	}
	if !CheckPassword("s3cret-pass", hash) {
		t.Fatal("CheckPassword rejected matching bcrypt password")
	}
	if CheckPassword("wrong-pass", hash) {
		t.Fatal("CheckPassword accepted wrong bcrypt password")
	}

	// Legacy MD5 hash compatibility (both lowercase and uppercase hex)
	shaed := sha512.Sum512_256([]byte("legacy-pass"))
	legacy := fmt.Sprintf("%x", md5.Sum(shaed[:]))
	if !CheckPassword("legacy-pass", legacy) {
		t.Fatal("CheckPassword rejected matching lowercase legacy MD5 hash")
	}
	if !CheckPassword("legacy-pass", strings.ToUpper(legacy)) {
		t.Fatal("CheckPassword rejected matching uppercase legacy MD5 hash")
	}
	if CheckPassword("other-pass", legacy) {
		t.Fatal("CheckPassword accepted wrong legacy MD5 password")
	}
}

func TestHashPasswordRejectsBcryptErrorWithoutMD5Fallback(t *testing.T) {
	tooLong := strings.Repeat("a", 73)
	hash, err := HashPassword(tooLong)
	if err == nil {
		t.Fatalf("expected bcrypt error for 73-byte password, got hash %q", hash)
	}
	if hash != "" {
		t.Fatalf("expected empty hash on error, got %q", hash)
	}
}
