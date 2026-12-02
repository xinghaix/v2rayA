package service

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
)

func TestEvaluateStartupAutoStartPolicies(t *testing.T) {
	cases := []struct {
		name      string
		policy    configure.AutoStartPolicy
		running   bool
		lastExit  string
		wantStart bool
		wantClear bool
	}{
		{"default running", configure.AutoStartPolicyDefault, true, configure.LastKernelExitRunning, true, false},
		{"default stopped", configure.AutoStartPolicyDefault, false, configure.LastKernelExitStopped, false, false},
		{"default crashed", configure.AutoStartPolicyDefault, false, configure.LastKernelExitCrashed, false, false},
		{"default crashed stale running", configure.AutoStartPolicyDefault, true, configure.LastKernelExitCrashed, false, true},
		{"default fresh", configure.AutoStartPolicyDefault, false, "", false, false},

		{"recover running", configure.AutoStartPolicyRecover, true, configure.LastKernelExitRunning, true, false},
		{"recover running exit after failed start cleared running", configure.AutoStartPolicyRecover, false, configure.LastKernelExitRunning, true, false},
		{"recover crashed", configure.AutoStartPolicyRecover, false, configure.LastKernelExitCrashed, true, false},
		{"recover explicit stop", configure.AutoStartPolicyRecover, false, configure.LastKernelExitStopped, false, false},
		{"recover fresh", configure.AutoStartPolicyRecover, false, "", false, false},

		{"always running", configure.AutoStartPolicyAlways, true, configure.LastKernelExitRunning, true, false},
		{"always stopped", configure.AutoStartPolicyAlways, false, configure.LastKernelExitStopped, true, false},
		{"always crashed", configure.AutoStartPolicyAlways, false, configure.LastKernelExitCrashed, true, false},
		{"always fresh", configure.AutoStartPolicyAlways, false, "", true, false},

		{"off running", configure.AutoStartPolicyOff, true, configure.LastKernelExitRunning, false, false},
		{"off crashed", configure.AutoStartPolicyOff, false, configure.LastKernelExitCrashed, false, false},
		{"off stopped", configure.AutoStartPolicyOff, false, configure.LastKernelExitStopped, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateStartupAutoStart(tc.policy, tc.running, tc.lastExit)
			if got.shouldStart != tc.wantStart {
				t.Errorf("shouldStart = %v, want %v (reason: %s)", got.shouldStart, tc.wantStart, got.reason)
			}
			if got.clearStaleRunning != tc.wantClear {
				t.Errorf("clearStaleRunning = %v, want %v", got.clearStaleRunning, tc.wantClear)
			}
		})
	}
}

func TestIsRetryableAutoStartError(t *testing.T) {
	nonRetryable := []error{
		v2ray.NoConnectedServerErr,
		common.Coded("NO_SERVER_SELECTED", errors.New("no server"), nil),
		asset.GFWListMissingError(),
		fmt.Errorf("%w from /usr/share/v2raya", ErrAssetsMissing),
		fmt.Errorf("%w: v2raya_core", where.NotFoundErr),
		common.Coded("CORE_NOT_FOUND", errors.New("not found"), nil),
		context.Canceled,
		context.DeadlineExceeded,
	}
	for _, err := range nonRetryable {
		if isRetryableAutoStartError(err) {
			t.Errorf("expected %v to be non-retryable", err)
		}
	}

	retryable := []error{
		common.Coded("CORE_START_FAILED", errors.New("timeout"), nil),
		common.Coded("TRANSPARENT_SETUP_FAILED", errors.New("iptables busy"), nil),
		errors.New("temporary network unavailable"),
	}
	for _, err := range retryable {
		if !isRetryableAutoStartError(err) {
			t.Errorf("expected %v to be retryable", err)
		}
	}
}

func TestAutoStartRetryWait(t *testing.T) {
	// Fixed interval
	for i := 1; i <= 5; i++ {
		if got := autoStartRetryWait(5*time.Second, false, i); got != 5*time.Second {
			t.Errorf("fixed retry %d = %s, want 5s", i, got)
		}
	}
	// Exponential backoff capped at 120s
	want := []time.Duration{
		5 * time.Second,
		10 * time.Second,
		20 * time.Second,
		40 * time.Second,
		80 * time.Second,
		120 * time.Second,
		120 * time.Second,
	}
	for i, w := range want {
		if got := autoStartRetryWait(5*time.Second, true, i+1); got != w {
			t.Errorf("backoff retry %d = %s, want %s", i+1, got, w)
		}
	}
	// Base interval larger than default cap stays at base
	if got := autoStartRetryWait(180*time.Second, true, 3); got != 180*time.Second {
		t.Errorf("large base interval = %s, want 180s", got)
	}
}

func TestStartupAutoStartRunnerRetriesThenSucceeds(t *testing.T) {
	var attempts int
	var sleeps []time.Duration
	r := &startupAutoStartRunner{
		delay:         3 * time.Second,
		maxRetries:    3,
		retryInterval: 5 * time.Second,
		retryBackoff:  true,
		isRunning:     func() bool { return false },
		startCore: func() error {
			attempts++
			if attempts < 3 {
				return common.Coded("TRANSPARENT_SETUP_FAILED", errors.New("network not ready"), nil)
			}
			return nil
		},
		sleep: func(_ context.Context, d time.Duration) bool {
			sleeps = append(sleeps, d)
			return true
		},
	}

	r.run(context.Background())

	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	wantSleeps := []time.Duration{3 * time.Second, 5 * time.Second, 10 * time.Second}
	if len(sleeps) != len(wantSleeps) {
		t.Fatalf("sleeps = %v, want %v", sleeps, wantSleeps)
	}
	for i, w := range wantSleeps {
		if sleeps[i] != w {
			t.Errorf("sleep[%d] = %s, want %s", i, sleeps[i], w)
		}
	}
}

func TestStartupAutoStartRunnerStopsAtMaxRetries(t *testing.T) {
	var attempts int
	r := &startupAutoStartRunner{
		maxRetries:    2,
		retryInterval: 5 * time.Second,
		retryBackoff:  false,
		isRunning:     func() bool { return false },
		startCore: func() error {
			attempts++
			return errors.New("transient failure")
		},
		sleep: func(_ context.Context, _ time.Duration) bool { return true },
	}

	r.run(context.Background())

	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (1 initial + 2 retries)", attempts)
	}
}

func TestStartupAutoStartRunnerAbortsOnNonRetryableError(t *testing.T) {
	var attempts int
	r := &startupAutoStartRunner{
		maxRetries:    5,
		retryInterval: 5 * time.Second,
		isRunning:     func() bool { return false },
		startCore: func() error {
			attempts++
			return v2ray.NoConnectedServerErr
		},
		sleep: func(_ context.Context, _ time.Duration) bool {
			t.Fatal("should not sleep after non-retryable error")
			return true
		},
	}

	r.run(context.Background())

	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestStartupAutoStartRunnerSkipsIfAlreadyRunning(t *testing.T) {
	var attempts int
	r := &startupAutoStartRunner{
		maxRetries: 3,
		isRunning:  func() bool { return true },
		startCore: func() error {
			attempts++
			return nil
		},
		sleep: func(_ context.Context, _ time.Duration) bool { return true },
	}

	r.run(context.Background())

	if attempts != 0 {
		t.Fatalf("attempts = %d, want 0 when core is already running", attempts)
	}
}

func TestStartupAutoStartRunnerCancelsDuringDelayOrSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var attempts atomic.Int32
	startedSleep := make(chan struct{})
	r := &startupAutoStartRunner{
		delay:         10 * time.Second,
		maxRetries:    3,
		retryInterval: 5 * time.Second,
		isRunning:     func() bool { return false },
		startCore: func() error {
			attempts.Add(1)
			return nil
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			close(startedSleep)
			return defaultSleep(ctx, d)
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.run(ctx)
	}()

	<-startedSleep
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runner did not stop promptly on cancellation")
	}
	if attempts.Load() != 0 {
		t.Fatalf("attempts = %d, want 0 after cancel during initial delay", attempts.Load())
	}
}

func TestStartupAutoStartRunnerRespectsMaxDuration(t *testing.T) {
	var attempts int
	r := &startupAutoStartRunner{
		maxRetries:    10,
		retryInterval: 50 * time.Millisecond,
		retryBackoff:  false,
		maxDuration:   80 * time.Millisecond,
		isRunning:     func() bool { return false },
		startCore: func() error {
			attempts++
			return errors.New("still booting")
		},
		sleep: defaultSleep,
	}

	start := time.Now()
	r.run(context.Background())
	elapsed := time.Since(start)

	if attempts >= 11 {
		t.Fatalf("attempts = %d, expected maxDuration to cap retries", attempts)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("elapsed = %s, expected runner to stop near maxDuration", elapsed)
	}
}
