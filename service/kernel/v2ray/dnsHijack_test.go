package v2ray

import (
	"github.com/v2rayA/v2rayA/db/configure"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// The hijack overwrites /etc/resolv.conf, so what was there has to come back
// when the proxy stops: a plain file by content, a symlink by target.
func TestBackupAndRestoreResolv(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	backup := filepath.Join(dir, "resolv.conf.backup")
	withPaths(t, resolv, backup)

	original := "nameserver 192.168.1.1\nsearch lan\n"
	if err := os.WriteFile(resolv, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	if err := backupResolv(); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if err := os.WriteFile(resolv, []byte(HijackFlag+"\nnameserver 127.2.0.17\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// A second hijack must not overwrite the backup with the hijacked file.
	if err := backupResolv(); err != nil {
		t.Fatalf("second backup: %v", err)
	}
	if !restoreResolv() {
		t.Fatal("restore reported failure")
	}
	b, err := os.ReadFile(resolv)
	if err != nil || string(b) != original {
		t.Fatalf("got %q, want %q (err %v)", b, original, err)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("the backup should be gone after a successful restore")
	}
}

func TestRestoreResolvWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	withPaths(t, filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "resolv.conf.backup"))
	if restoreResolv() {
		t.Error("restore must report failure when nothing was saved")
	}
}

func TestRestoreResolvIgnoresEmptyBackup(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	backup := filepath.Join(dir, "resolv.conf.backup")
	withPaths(t, resolv, backup)

	current := []byte("nameserver 192.0.2.53\n")
	if err := os.WriteFile(resolv, current, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if restoreResolv() {
		t.Fatal("restore must report failure for an empty backup")
	}
	got, err := os.ReadFile(resolv)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(current) {
		t.Fatalf("resolver changed to %q, want %q", got, current)
	}
}

func withPaths(t *testing.T, resolv, backup string) {
	t.Helper()
	oldResolv, oldBackup := resolvPath, resolvBackupPath
	resolvPath, resolvBackupPath = resolv, backup
	t.Cleanup(func() { resolvPath, resolvBackupPath = oldResolv, oldBackup })
}

func TestResolvHijackerConcurrentResetRemove(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	withPaths(t, resolv, filepath.Join(dir, "backup"))
	original := "nameserver 192.0.2.53\n"
	if err := os.WriteFile(resolv, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	previous := configure.GetSettingNotNil()
	setting := *previous
	setting.Transparent = configure.TransparentFollowRule
	if err := configure.SetSetting(&setting); err != nil {
		t.Fatal(err)
	}
	defer configure.SetSetting(previous)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				resetResolvHijacker()
				removeResolvHijacker()
			}
		}()
	}
	wg.Wait()
	removeResolvHijacker()
	got, err := os.ReadFile(resolv)
	if err != nil || string(got) != original {
		t.Fatalf("resolver not restored: %q, %v", got, err)
	}
}

func TestBackupAndRestoreEmptyResolv(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	backup := filepath.Join(dir, "resolv.conf.backup")
	withPaths(t, resolv, backup)
	if err := os.WriteFile(resolv, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := backupResolv(); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if err := os.WriteFile(resolv, []byte(HijackFlag+"\nnameserver 127.2.0.17\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !restoreResolv() {
		t.Fatal("an empty original was not restored")
	}
	if b, err := os.ReadFile(resolv); err != nil || len(b) != 0 {
		t.Fatalf("got %q (err %v), want an empty file", b, err)
	}
}

func TestHijackResolvSkipsRedundantWritesAndRepairsDrift(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	backup := filepath.Join(dir, "resolv.conf.backup")
	withPaths(t, resolv, backup)

	if err := os.WriteFile(resolv, []byte("nameserver 192.168.1.1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	h := &ResolvHijacker{desired: []byte(HijackFlag + "\nnameserver 127.2.0.17\nnameserver 223.5.5.5\n")}
	if err := h.HijackResolv(); err != nil {
		t.Fatalf("initial HijackResolv: %v", err)
	}
	// Backdate mtime so any subsequent write would advance it noticeably.
	fi1, err := os.Stat(resolv)
	if err != nil {
		t.Fatal(err)
	}
	past := fi1.ModTime().Add(-time.Hour)
	if err := os.Chtimes(resolv, past, past); err != nil {
		t.Fatal(err)
	}

	if err := h.HijackResolv(); err != nil {
		t.Fatalf("steady-state HijackResolv: %v", err)
	}
	fi2, err := os.Stat(resolv)
	if err != nil {
		t.Fatal(err)
	}
	if !fi2.ModTime().Equal(past) {
		t.Fatalf("steady-state HijackResolv rewrote unchanged resolv.conf: mtime %v != %v", fi2.ModTime(), past)
	}

	// External modification must still be repaired immediately.
	if err := os.WriteFile(resolv, []byte("nameserver 10.0.0.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := h.HijackResolv(); err != nil {
		t.Fatalf("repair HijackResolv: %v", err)
	}
	got, err := os.ReadFile(resolv)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(h.desired) {
		t.Fatalf("repaired resolv.conf = %q, want %q", got, h.desired)
	}

	// Replacing with a symlink (even pointing to identical content) must replace link with a regular file.
	target := filepath.Join(dir, "systemd-resolv.conf")
	if err := os.WriteFile(target, h.desired, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(resolv); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, resolv); err != nil {
		t.Fatal(err)
	}
	if err := h.HijackResolv(); err != nil {
		t.Fatalf("symlink repair HijackResolv: %v", err)
	}
	fi3, err := os.Lstat(resolv)
	if err != nil {
		t.Fatal(err)
	}
	if fi3.Mode()&os.ModeSymlink != 0 {
		t.Fatal("HijackResolv left symlink in place instead of replacing with regular file")
	}
}
