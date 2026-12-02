package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const autoStartMaxBackoff = 120 * time.Second

var (
	startupAutoStartMu     sync.Mutex
	startupAutoStartCancel context.CancelFunc
)

// CancelStartupAutoStart cancels any pending startup auto-start delay or retry
// loop so manual user control or shutdown immediately takes precedence.
func CancelStartupAutoStart() {
	startupAutoStartMu.Lock()
	cancel := startupAutoStartCancel
	startupAutoStartMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type autoStartDecision struct {
	shouldStart       bool
	clearStaleRunning bool
	warnAbnormalExit  bool
	reason            string
}

func evaluateStartupAutoStart(policy configure.AutoStartPolicy, running bool, lastExit string) autoStartDecision {
	switch policy {
	case configure.AutoStartPolicyOff:
		return autoStartDecision{
			shouldStart: false,
			reason:      "startup auto-start is disabled by policy (off)",
		}
	case configure.AutoStartPolicyRecover:
		switch lastExit {
		case configure.LastKernelExitStopped:
			return autoStartDecision{
				shouldStart: false,
				reason:      "v2ray-core was explicitly stopped before exit; skipping startup auto-start (policy=recover)",
			}
		case configure.LastKernelExitCrashed:
			return autoStartDecision{
				shouldStart:      true,
				warnAbnormalExit: true,
				reason:           "v2ray-core exited abnormally the last time; attempting bounded recovery (policy=recover)",
			}
		case configure.LastKernelExitRunning:
			return autoStartDecision{
				shouldStart: true,
				reason:      "v2ray-core was running when v2rayA last exited; attempting to restore (policy=recover)",
			}
		default:
			if running {
				return autoStartDecision{
					shouldStart: true,
					reason:      "v2ray-core was running when v2rayA last exited; attempting to restore (policy=recover)",
				}
			}
			return autoStartDecision{
				shouldStart: false,
				reason:      "v2ray-core was not running when v2rayA last exited (policy=recover)",
			}
		}
	case configure.AutoStartPolicyAlways:
		if lastExit == configure.LastKernelExitCrashed {
			return autoStartDecision{
				shouldStart:      true,
				warnAbnormalExit: true,
				reason:           "v2ray-core exited abnormally the last time; attempting startup auto-start (policy=always)",
			}
		}
		return autoStartDecision{
			shouldStart: true,
			reason:      "attempting startup auto-start (policy=always)",
		}
	default:
		// AutoStartPolicyDefault: preserve historical behavior.
		switch lastExit {
		case configure.LastKernelExitCrashed:
			return autoStartDecision{
				shouldStart:       false,
				clearStaleRunning: running,
				warnAbnormalExit:  true,
				reason:            "v2ray-core exited abnormally the last time; check the logs for details",
			}
		case configure.LastKernelExitRunning:
			if running {
				return autoStartDecision{
					shouldStart: true,
					reason:      "v2ray-core was running when v2rayA last exited; attempting to restore",
				}
			}
			return autoStartDecision{
				shouldStart: false,
				reason:      "v2ray-core was not running when v2rayA last exited",
			}
		default:
			if running {
				return autoStartDecision{
					shouldStart: true,
					reason:      "v2ray-core was running when v2rayA last exited; attempting to restore",
				}
			}
			return autoStartDecision{
				shouldStart: false,
				reason:      "v2ray-core was not running when v2rayA last exited",
			}
		}
	}
}

func isRetryableAutoStartError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, v2ray.NoConnectedServerErr) || errors.Is(err, ErrAssetsMissing) || errors.Is(err, where.NotFoundErr) {
		return false
	}
	var coded *common.CodedError
	if errors.As(err, &coded) {
		switch coded.Code {
		case "NO_SERVER_SELECTED", "GFWLIST_MISSING", "CORE_NOT_FOUND":
			return false
		}
	}
	return true
}

func autoStartRetryWait(baseInterval time.Duration, backoff bool, retryNumber int) time.Duration {
	if baseInterval <= 0 {
		baseInterval = time.Duration(configure.DefaultAutoStartRetryInterval) * time.Second
	}
	if !backoff || retryNumber <= 1 {
		return baseInterval
	}
	capWait := autoStartMaxBackoff
	if baseInterval > capWait {
		capWait = baseInterval
	}
	wait := baseInterval
	for i := 1; i < retryNumber; i++ {
		if wait >= capWait/2 {
			return capWait
		}
		wait *= 2
	}
	if wait > capWait {
		return capWait
	}
	return wait
}

type startupAutoStartRunner struct {
	delay         time.Duration
	maxRetries    int
	retryInterval time.Duration
	retryBackoff  bool
	maxDuration   time.Duration
	isRunning     func() bool
	startCore     func() error
	sleep         func(ctx context.Context, d time.Duration) bool
}

func defaultSleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *startupAutoStartRunner) run(ctx context.Context) {
	if r.delay > 0 {
		log.Info("waiting %s before startup auto-start", r.delay)
		if !r.sleep(ctx, r.delay) {
			log.Info("startup auto-start cancelled before initial attempt")
			return
		}
	}

	attemptCtx := ctx
	var attemptCancel context.CancelFunc
	if r.maxDuration > 0 {
		attemptCtx, attemptCancel = context.WithTimeout(ctx, r.maxDuration)
		defer attemptCancel()
	}

	totalAttempts := 1 + r.maxRetries
	for attempt := 1; attempt <= totalAttempts; attempt++ {
		if attemptCtx.Err() != nil {
			if errors.Is(attemptCtx.Err(), context.DeadlineExceeded) {
				log.Warn("startup auto-start stopped: exceeded max duration (%s)", r.maxDuration)
			} else {
				log.Info("startup auto-start cancelled")
			}
			return
		}

		ConfigurationMu.Lock()
		if attemptCtx.Err() != nil {
			ConfigurationMu.Unlock()
			return
		}
		if r.isRunning() {
			ConfigurationMu.Unlock()
			log.Info("startup auto-start skipped: v2ray-core is already running")
			return
		}
		err := r.startCore()
		ConfigurationMu.Unlock()

		if err == nil {
			if attempt > 1 {
				log.Info("startup auto-start succeeded on attempt %d/%d", attempt, totalAttempts)
			}
			return
		}

		if !isRetryableAutoStartError(err) {
			log.Error("failed to start v2ray-core (non-retryable): %v", err)
			return
		}

		if attempt >= totalAttempts {
			log.Error("failed to start v2ray-core after %d attempt(s): %v", totalAttempts, err)
			return
		}

		wait := autoStartRetryWait(r.retryInterval, r.retryBackoff, attempt)
		log.Warn("startup auto-start attempt %d/%d failed: %v; retrying in %s", attempt, totalAttempts, err, wait)
		if !r.sleep(attemptCtx, wait) {
			if errors.Is(attemptCtx.Err(), context.DeadlineExceeded) {
				log.Warn("startup auto-start stopped: exceeded max duration (%s)", r.maxDuration)
			} else {
				log.Info("startup auto-start cancelled while waiting to retry")
			}
			return
		}
	}
}

// StartStartupAutoStart evaluates the persisted startup auto-start policy and,
// if enabled for the current boot state, launches a bounded background runner.
// The returned stop function cancels the runner and waits for it to finish.
func StartStartupAutoStart(setting *configure.Setting, running bool, lastExit string) func() {
	policy := configure.ResolveAutoStartPolicy(setting)
	decision := evaluateStartupAutoStart(policy, running, lastExit)

	if decision.warnAbnormalExit {
		log.Warn("%s", decision.reason)
	} else {
		log.Info("%s", decision.reason)
	}
	if decision.clearStaleRunning {
		log.Warn("the running flag was left set after a crash; clearing it")
		_ = configure.SetRunning(false)
	}
	if !decision.shouldStart {
		return func() {}
	}

	if setting == nil {
		setting = configure.GetSettingNotNil()
	}
	runner := &startupAutoStartRunner{
		delay:         time.Duration(setting.AutoStartDelay) * time.Second,
		maxRetries:    setting.AutoStartMaxRetries,
		retryInterval: time.Duration(setting.AutoStartRetryInterval) * time.Second,
		retryBackoff:  setting.AutoStartRetryBackoff,
		maxDuration:   time.Duration(setting.AutoStartMaxDuration) * time.Second,
		isRunning:     v2ray.ProcessManager.Running,
		startCore:     startV2rayCore,
		sleep:         defaultSleep,
	}

	ctx, cancel := context.WithCancel(context.Background())
	startupAutoStartMu.Lock()
	if startupAutoStartCancel != nil {
		startupAutoStartCancel()
	}
	startupAutoStartCancel = cancel
	startupAutoStartMu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			startupAutoStartMu.Lock()
			startupAutoStartCancel = nil
			startupAutoStartMu.Unlock()
		}()
		runner.run(ctx)
	}()

	return func() {
		cancel()
		<-done
	}
}
