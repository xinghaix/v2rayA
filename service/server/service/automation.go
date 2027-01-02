package service

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

var (
	automationCancelMu sync.Mutex
	automationCancel   context.CancelFunc
	automationWake     = make(chan struct{}, 1)
)

func CancelAutomation() {
	automationCancelMu.Lock()
	defer automationCancelMu.Unlock()
	if automationCancel != nil {
		automationCancel()
	}
}

func NotifyAutomation() {
	select {
	case automationWake <- struct{}{}:
	default:
	}
}

type subscriptionSchedule struct {
	signature                         string
	nextUpdate, nextHealth, nextRetry time.Time
	// retryFromOutage records that the reserved nextRetry was armed by an
	// actual all-unavailable health result. A retry reserved before a regular
	// fetch, or re-armed after its cancellation, must not grant the direct
	// fallback: no outage was detected for it.
	retryFromOutage    bool
	warnedUnprobeable  bool
	authGuardFailures  int
}

type subscriptionFetcher func(context.Context, string, bool) ([]serverObj.ServerObj, subscriptionMetadata, error)

type automation struct {
	subscriptions map[int64]*subscriptionSchedule
	now           func() time.Time
	probe         func(context.Context, []serverObj.ServerObj, string) []subscriptionProbeResult
	fetch         subscriptionFetcher
}

func newAutomation() *automation {
	return &automation{
		subscriptions: map[int64]*subscriptionSchedule{},
		now:           time.Now,
		probe:         probeClonedSubscriptionWithContext,
		fetch:         fetchSubscriptionForAutomation,
	}
}

const perSubscriptionAutomationTimeout = 3 * time.Minute

func subscriptionPolicySignature(sub *configure.SubscriptionRaw) string {
	b, _ := json.Marshal(struct {
		ID          int64
		Address     string
		Mode        configure.SubscriptionUpdateMode
		Regular     int
		AllowDirect bool
		Failsafe    int
		UserAgent   string
		Temporary   bool
		Disabled    bool
		AutoPinCert string
	}{sub.DatabaseID, sub.Address, sub.UpdateMode, sub.UpdateIntervalMinutes, sub.AllowDirectRecovery, sub.FailureIntervalMinutes, sub.UserAgent, sub.Temporary, sub.Disabled, sub.AutoPinCert})
	return string(b)
}

func isDefaultAutomationFetcher(fn subscriptionFetcher) bool {
	if fn == nil {
		return true
	}
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(fetchSubscriptionForAutomation).Pointer()
}

func fetchSubscriptionForAutomation(ctx context.Context, address string, allowDirectFallback bool) ([]serverObj.ServerObj, subscriptionMetadata, error) {
	return fetchSubscriptionForAutomationWithUA(ctx, address, "", allowDirectFallback)
}

func fetchSubscriptionForAutomationWithUA(ctx context.Context, address, userAgent string, allowDirectFallback bool) ([]serverObj.ServerObj, subscriptionMetadata, error) {
	nodes, meta, _, err := fetchSubscriptionWithPlan(ctx, address, SubscriptionFetchOptions{}, userAgent, 30*time.Second)
	mode := configure.GetSettingNotNil().ProxyModeWhenSubscribe
	if err != nil && allowDirectFallback && ctx.Err() == nil && (mode == configure.ProxyModeProxy || mode == configure.ProxyModePac) {
		log.Warn("[Subscriptions] Fail-safe recovery for %s: configured download route failed; retrying directly", subscriptionHost(address))
		nodes, meta, _, err = fetchSubscriptionWithPlan(ctx, address, SubscriptionFetchOptions{FetchMode: string(configure.ProxyModeDirect)}, userAgent, 30*time.Second)
		return nodes, meta, err
	}
	return nodes, meta, err
}

func findSubscriptionByDatabaseID(id int64) (int, *configure.SubscriptionRaw) {
	index := configure.GetSubscriptionIndexByDatabaseID(id)
	if index < 0 {
		return -1, nil
	}
	sub := configure.GetSubscription(index)
	if sub == nil || sub.DatabaseID != id {
		return -1, nil
	}
	return index, sub
}

func (a *automation) applyUpdate(ctx context.Context, observed *configure.SubscriptionRaw, nodes []serverObj.ServerObj, meta subscriptionMetadata) (*configure.SubscriptionRaw, error) {
	ConfigurationMu.Lock()
	defer ConfigurationMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	index, current := findSubscriptionByDatabaseID(observed.DatabaseID)
	if current == nil || current.Disabled || subscriptionPolicySignature(current) != subscriptionPolicySignature(observed) {
		return nil, fmt.Errorf("subscription changed during update")
	}
	if suspicious, reason, samples := checkSuspiciousSubscriptionUpdate(current.Servers, nodes); suspicious {
		return nil, suspiciousUpdateError(len(current.Servers), len(nodes), reason, samples)
	}
	if current.AutoSelect {
		if err := SelectServersFromSubscription(index, true); err != nil {
			return nil, err
		}
	}
	if err := storeSubscriptionUpdate(index, current, nodes, meta, false); err != nil {
		if current.AutoSelect {
			_ = SelectServersFromSubscription(index, false)
		}
		return nil, err
	}
	if RefreshConnectedSubscriptionCertPins(ctx, index) && v2ray.ProcessManager.Running() {
		if err := v2ray.UpdateV2RayConfig(); err != nil {
			log.Warn("[Subscriptions] automation refreshed cert pins for %d, but core reload failed: %v", observed.DatabaseID, err)
		}
	}
	if current.AutoSelect {
		if err := SelectServersFromSubscription(index, false); err != nil {
			return nil, err
		}
	}
	_, updated := findSubscriptionByDatabaseID(observed.DatabaseID)
	return updated, nil
}

func subscriptionNodes(sub *configure.SubscriptionRaw) []serverObj.ServerObj {
	nodes := make([]serverObj.ServerObj, len(sub.Servers))
	for i := range sub.Servers {
		nodes[i] = sub.Servers[i].ServerObj
	}
	return nodes
}

func anyHealthy(results []subscriptionProbeResult) bool {
	for _, result := range results {
		if result.err == nil {
			return true
		}
	}
	return false
}

func isIntervalMode(mode configure.SubscriptionUpdateMode) bool {
	return mode == configure.SubscriptionUpdateAtInterval || mode == configure.SubscriptionUpdateIntervalFailsafe
}

func prioritizeSubscriptionProbeNodes(sub *configure.SubscriptionRaw, nodes []serverObj.ServerObj) []serverObj.ServerObj {
	if len(nodes) <= 1 || sub == nil {
		return nodes
	}
	subIndex := configure.GetSubscriptionIndexByDatabaseID(sub.DatabaseID)
	if subIndex < 0 {
		return nodes
	}
	connected := configure.GetConnectedServers()
	if connected == nil || connected.Len() == 0 {
		return nodes
	}
	preferred := make([]bool, len(nodes))
	hasPreferred := false
	for _, ref := range connected.Get() {
		if ref.TYPE == configure.SubscriptionServerType && ref.Sub == subIndex && ref.ID >= 1 && ref.ID <= len(nodes) {
			if !preferred[ref.ID-1] {
				preferred[ref.ID-1] = true
				hasPreferred = true
			}
		}
	}
	if !hasPreferred {
		return nodes
	}
	ordered := make([]serverObj.ServerObj, 0, len(nodes))
	for i, node := range nodes {
		if preferred[i] {
			ordered = append(ordered, node)
		}
	}
	for i, node := range nodes {
		if !preferred[i] {
			ordered = append(ordered, node)
		}
	}
	return ordered
}

func (a *automation) subscriptionUnavailable(ctx context.Context, sub *configure.SubscriptionRaw, probeURL string, state *subscriptionSchedule) (bool, error) {
	if sub != nil && sub.Servers == nil {
		// step() loads metadata only; load server rows lazily only when actually probing.
		ConfigurationMu.Lock()
		_, full := findSubscriptionByDatabaseID(sub.DatabaseID)
		ConfigurationMu.Unlock()
		if full != nil {
			sub = full
		}
	}
	nodes := cloneProbeNodes(subscriptionNodes(sub))
	for _, node := range nodes {
		if node == nil {
			if !state.warnedUnprobeable {
				log.Warn("[Subscriptions] Subscription %d contains candidates that cannot be probed in isolation; fail-safe recovery is suspended, regular updates remain enabled", sub.DatabaseID)
				state.warnedUnprobeable = true
			}
			// An unsupported probe is unknown health, not evidence that every
			// candidate is down. Do not repeatedly download plugin subscriptions.
			return false, ctx.Err()
		}
	}
	state.warnedUnprobeable = false
	nodes = prioritizeSubscriptionProbeNodes(sub, nodes)
	results := a.probe(ctx, nodes, probeURL)
	return !anyHealthy(results), ctx.Err()
}

func (a *automation) process(ctx context.Context, sub *configure.SubscriptionRaw, probeURL string) (err error) {
	now := a.now()
	signature := subscriptionPolicySignature(sub)
	state := a.subscriptions[sub.DatabaseID]
	if state == nil || state.signature != signature {
		state = &subscriptionSchedule{signature: signature, nextUpdate: now}
		a.subscriptions[sub.DatabaseID] = state
	}

	regularDue := !state.nextUpdate.IsZero() && !now.Before(state.nextUpdate)
	retryDue := !state.nextRetry.IsZero() && !now.Before(state.nextRetry)
	healthDue := !state.nextHealth.IsZero() && !now.Before(state.nextHealth)
	interval := time.Duration(sub.FailureIntervalMinutes) * time.Minute
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("subscription update panicked: %v", recovered)
			finished := a.now()
			// A failed job must not leave an expired deadline spinning the worker.
			if regularDue {
				state.nextUpdate = time.Time{}
				if isIntervalMode(sub.UpdateMode) {
					state.nextUpdate = finished.Add(time.Duration(sub.UpdateIntervalMinutes) * time.Minute)
				}
			}
			if !state.nextHealth.IsZero() {
				state.nextHealth = finished.Add(interval)
			}
			if !state.nextRetry.IsZero() {
				state.nextRetry = finished.Add(interval)
			}
		}
	}()
	if healthDue && !regularDue && !retryDue {
		state.nextHealth = now.Add(interval)
		unavailable, err := a.subscriptionUnavailable(ctx, sub, probeURL, state)
		if err != nil {
			state.nextHealth = a.now().Add(interval)
			return err
		}
		if !unavailable {
			state.nextHealth = a.now().Add(time.Duration(sub.FailureIntervalMinutes) * time.Minute)
			return nil
		}
		retryDue = true
		state.retryFromOutage = true
		state.nextHealth = time.Time{}
	}

	if !regularDue && !retryDue {
		return nil
	}
	if sub.UpdateMode == configure.SubscriptionUpdateIntervalFailsafe {
		// Reserve a retry before cancellable work; a dashboard mutation must
		// not consume the only deadline that can resume recovery. The
		// reservation never touches retryFromOutage: only an actual
		// all-unavailable health result arms the direct fallback, and a
		// cancelled regular fetch therefore never promotes itself into a
		// direct recovery attempt when its retry is re-armed below.
		state.nextHealth = time.Time{}
		state.nextRetry = a.now().Add(interval)
		if regularDue {
			state.nextUpdate = a.now().Add(time.Duration(sub.UpdateIntervalMinutes) * time.Minute)
		}
		defer func() {
			if ctx.Err() != nil {
				state.nextRetry = a.now().Add(interval)
				if regularDue {
					state.nextUpdate = a.now().Add(time.Duration(sub.UpdateIntervalMinutes) * time.Minute)
				}
			}
		}()
	}
	var nodes []serverObj.ServerObj
	var meta subscriptionMetadata
	allowDirect := retryDue && state.retryFromOutage && sub.AllowDirectRecovery
	if sub.UserAgent != "" && a.fetch == nil {
		nodes, meta, err = fetchSubscriptionForAutomationWithUA(ctx, sub.Address, sub.UserAgent, allowDirect)
	} else {
		// Preserve custom test hooks injected via a.fetch while using per-subscription UA in production.
		if sub.UserAgent != "" && isDefaultAutomationFetcher(a.fetch) {
			nodes, meta, err = fetchSubscriptionForAutomationWithUA(ctx, sub.Address, sub.UserAgent, allowDirect)
		} else {
			nodes, meta, err = a.fetch(ctx, sub.Address, allowDirect)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		updated, applyErr := a.applyUpdate(ctx, sub, nodes, meta)
		if applyErr == nil {
			sub = updated
			state.authGuardFailures = 0
			v2ray.ApiFeed.ProductMessage("catalog_changed", nil)
		} else {
			err = applyErr
		}
	}
	var authGuardBackoff time.Duration
	if err != nil {
		log.Warn("[Subscriptions] Update %d failed; saved candidates retained: %v", sub.DatabaseID, err)
		configure.SetSubscriptionRuntimeError(sub.DatabaseID, err.Error())
		v2ray.ApiFeed.ProductMessage("catalog_changed", nil)
		if isAuthOrExpiryError(err) {
			state.authGuardFailures++
			shift := min(state.authGuardFailures-1, 7)
			authGuardBackoff = min(24*time.Hour, (15*time.Minute)<<shift)
		}
	}

	finished := a.now()
	if regularDue {
		state.nextUpdate = time.Time{}
		if isIntervalMode(sub.UpdateMode) {
			delay := time.Duration(sub.UpdateIntervalMinutes) * time.Minute
			if authGuardBackoff > delay {
				delay = authGuardBackoff
			}
			state.nextUpdate = finished.Add(delay)
		}
	}
	if sub.UpdateMode != configure.SubscriptionUpdateIntervalFailsafe {
		state.nextHealth, state.nextRetry = time.Time{}, time.Time{}
		state.retryFromOutage = false
		return nil
	}
	unavailable, err := a.subscriptionUnavailable(ctx, sub, probeURL, state)
	if err != nil {
		return err
	}
	state.nextHealth, state.nextRetry = time.Time{}, time.Time{}
	state.retryFromOutage = false
	if !unavailable {
		state.nextHealth = a.now().Add(interval)
	} else {
		retryDelay := interval
		if authGuardBackoff > retryDelay {
			retryDelay = authGuardBackoff
		}
		state.nextRetry = a.now().Add(retryDelay)
		state.retryFromOutage = true
	}
	return nil
}

func (a *automation) nextDeadline() time.Time {
	var next time.Time
	for _, state := range a.subscriptions {
		for _, candidate := range []time.Time{state.nextUpdate, state.nextHealth, state.nextRetry} {
			if !candidate.IsZero() && (next.IsZero() || candidate.Before(next)) {
				next = candidate
			}
		}
	}
	return next
}

// step runs due jobs serially. If a pass takes longer than its interval, a
// second pass is never started in parallel; the next deadline starts at the
// completion time.
func (a *automation) step(parent context.Context) time.Time {
	ctx, cancel := context.WithCancel(parent)
	automationCancelMu.Lock()
	automationCancel = cancel
	automationCancelMu.Unlock()
	defer func() {
		cancel()
		automationCancelMu.Lock()
		automationCancel = nil
		automationCancelMu.Unlock()
	}()

	ConfigurationMu.Lock()
	subs := configure.GetSubscriptionMetas()
	probeURL := configure.GetOutboundSetting(configure.DefaultOutboundName).ProbeURL
	ConfigurationMu.Unlock()
	if probeURL == "" {
		probeURL = HttpTestURL
	}
	active := map[int64]bool{}
	for index := range subs {
		sub := &subs[index]
		if sub.Disabled || sub.UpdateMode == configure.SubscriptionUpdateDisabled || sub.IsLocal() || sub.Temporary {
			continue
		}
		active[sub.DatabaseID] = true
		subCtx, subCancel := context.WithTimeout(ctx, perSubscriptionAutomationTimeout)
		err := a.process(subCtx, sub, probeURL)
		subCancel()
		if err != nil {
			if ctx.Err() != nil {
				return a.nextDeadline()
			}
			log.Warn("[Subscriptions] automation failed for %d: %v", sub.DatabaseID, err)
		}
	}
	for id := range a.subscriptions {
		if !active[id] {
			delete(a.subscriptions, id)
		}
	}
	return a.nextDeadline()
}

func StartAutomation() func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker := newAutomation()
		for {
			next := worker.step(ctx)
			if ctx.Err() != nil {
				return
			}
			var timer *time.Timer
			var timerC <-chan time.Time
			if !next.IsZero() {
				delay := time.Until(next)
				if delay < 0 {
					delay = 0
				}
				timer = time.NewTimer(delay)
				timerC = timer.C
			}
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-automationWake:
				if timer != nil {
					timer.Stop()
				}
			case <-timerC:
			}
		}
	}()
	return func() { cancel(); <-done }
}
