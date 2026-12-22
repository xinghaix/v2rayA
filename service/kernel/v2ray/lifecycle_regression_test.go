package v2ray

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func TestRunningConcurrentLifecycle(t *testing.T) {
	var m CoreProcessManager
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 10000 {
			m.mu.Lock()
			m.p = &Process{}
			m.mu.Unlock()
			m.mu.Lock()
			m.p = nil
			m.mu.Unlock()
		}
	}()
	for range 10000 {
		m.Running()
	}
	wg.Wait()
}

func TestProcessCloseAfterReaped(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	p := &Process{proc: cmd.Process, template: &Template{}, procCancel: func() {}}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestNewProcessEarlyExit(t *testing.T) {
	bin, err := exec.LookPath("false")
	if err != nil {
		t.Fatal(err)
	}
	env := conf.GetEnvironmentConfig()
	previous := *env
	t.Cleanup(func() { *env = previous })
	env.Config = t.TempDir()
	env.V2rayAssetsDirectory = env.Config
	env.V2rayBin = bin
	env.CoreStartupTimeout = 2
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	exited := make(chan struct{})
	closed := 0
	tmpl := &Template{
		API:       &coreObj.APIObject{},
		ApiPort:   port,
		ApiCloses: []func(){func() { closed++ }},
	}
	_, err = NewProcess(tmpl, func() error { return nil }, func() error { return nil }, func(*Process) { close(exited) })
	<-exited
	if err == nil || !strings.Contains(err.Error(), "exited right after starting") {
		t.Fatalf("startup error: %v", err)
	}
	if closed != 1 {
		t.Fatalf("template closed %d times after early exit, want 1", closed)
	}
}

func TestNewProcessTimeoutClosesTemplateAndCancelsCore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell and signal behavior")
	}
	env := conf.GetEnvironmentConfig()
	previous := *env
	t.Cleanup(func() { *env = previous })
	dir := t.TempDir()
	env.Config = dir
	env.V2rayAssetsDirectory = dir
	env.CoreStartupTimeout = 1

	pidFile := filepath.Join(dir, "core.pid")
	script := filepath.Join(dir, "hang-core.sh")
	// Ignore SIGTERM so only context cancellation (SIGKILL) terminates the child.
	body := "#!/bin/sh\ntrap '' TERM\necho $$ > " + strconv.Quote(pidFile) + "\nwhile :; do sleep 1; done\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	env.V2rayBin = script

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	closed := 0
	var unexpectedStop atomic.Bool
	tmpl := &Template{
		API:       &coreObj.APIObject{},
		ApiPort:   port,
		ApiCloses: []func(){func() { closed++ }},
	}
	_, err = NewProcess(tmpl, func() error { return nil }, func() error { return nil }, func(*Process) {
		unexpectedStop.Store(true)
	})
	if err == nil || !strings.Contains(err.Error(), "did not open its API port") {
		t.Fatalf("startup timeout error = %v", err)
	}
	if closed != 1 {
		t.Fatalf("template closed %d times after timeout, want 1", closed)
	}

	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("child did not write pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatalf("invalid child pid %q: %v", string(rawPID), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatalf("timed-out child process %d is still alive after NewProcess returned", pid)
	}
	if unexpectedStop.Load() {
		t.Fatal("timed-out process termination triggered unexpected-stop callback")
	}
}

func TestTemplateCloseIsIdempotent(t *testing.T) {
	closed := 0
	tmpl := &Template{
		ApiCloses: []func(){
			func() { closed++ },
			ObservatoryProducer(0, nil),
		},
	}
	if err := tmpl.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := tmpl.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if closed != 1 {
		t.Fatalf("close callback ran %d times, want 1", closed)
	}
}

func TestNewProcessFailedConfigWriteClosesTemplate(t *testing.T) {
	env := conf.GetEnvironmentConfig()
	previous := *env
	t.Cleanup(func() { *env = previous })
	// A file where the config directory should be fails the config write,
	// the first exit before the process owns the template.
	env.Config = filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(env.Config, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	closed := 0
	tmpl := &Template{API: &coreObj.APIObject{}, ApiCloses: []func(){func() { closed++ }}}
	_, err := NewProcess(tmpl, func() error { return nil }, func() error { return nil }, func(*Process) {})
	if err == nil || !strings.Contains(err.Error(), "could not write the core config") {
		t.Fatalf("unwritable config directory did not fail the start: %v", err)
	}
	if closed != 1 {
		t.Fatalf("template closed %d times after the failed start, want 1", closed)
	}
}
