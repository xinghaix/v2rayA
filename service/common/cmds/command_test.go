package cmds

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecCommandsDirectAndBatched(t *testing.T) {
	t.Run("simple lines execute directly and preserve errors", func(t *testing.T) {
		dir := t.TempDir()
		f1 := filepath.Join(dir, "a")
		f2 := filepath.Join(dir, "b")
		script := "touch " + f1 + "\ntouch " + f2 + "\n"
		if err := ExecCommands(script, true); err != nil {
			t.Fatalf("ExecCommands direct: %v", err)
		}
		if _, err := os.Stat(f1); err != nil {
			t.Fatalf("expected %s to exist: %v", f1, err)
		}
		if _, err := os.Stat(f2); err != nil {
			t.Fatalf("expected %s to exist: %v", f2, err)
		}

		// stopWhenError=true must stop on first failing line and include line context.
		f3 := filepath.Join(dir, "c")
		err := ExecCommands("false\ntouch "+f3, true)
		if err == nil || !strings.Contains(err.Error(), "false") {
			t.Fatalf("expected error mentioning false, got %v", err)
		}
		if _, statErr := os.Stat(f3); !os.IsNotExist(statErr) {
			t.Fatalf("subsequent command should not have run on stopWhenError=true")
		}
	})

	t.Run("all-tolerant stopWhenError=true batches cleanly", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "ok")
		script := `
# comment ignored
false 2>/dev/null || true
touch ` + out + ` 2>/dev/null || true
nonexistent_cmd_xyz_12345 2>/dev/null || true
`
		if err := ExecCommands(script, true); err != nil {
			t.Fatalf("all-tolerant batch failed: %v", err)
		}
		if _, err := os.Stat(out); err != nil {
			t.Fatalf("expected %s to be created in batch: %v", out, err)
		}
	})

	t.Run("stopWhenError=false batches all lines and reports failure", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "ran")
		err := ExecCommands("false\ntouch "+out, false)
		if err == nil {
			t.Fatal("expected non-nil error from failing line in stopWhenError=false batch")
		}
		if _, statErr := os.Stat(out); statErr != nil {
			t.Fatalf("expected second command to still run after first failure: %v", statErr)
		}
	})
}
