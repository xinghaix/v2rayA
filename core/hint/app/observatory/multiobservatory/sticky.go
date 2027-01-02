package multiobservatory

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xray_obs "github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
	"google.golang.org/protobuf/proto"
)

const (
	PolicyStickyLeastPing = "stickyleastping"
	PolicyStickyFailover  = "stickyfailover"

	RecoveryKeep   = "keep"
	RecoveryReturn = "return"
	RecoveryFaster = "faster"

	defaultStickyProbeURL        = "https://www.gstatic.com/generate_204"
	defaultStickyProbeInterval   = 60 * time.Second
	defaultStickyProbeTimeout    = 5 * time.Second
	defaultStickyLeastPingFails  = 3
	defaultStickyToleranceMs     = 30
	defaultStickyConsecutiveWins = 3
	defaultStickyMinDwellMinutes = 10
	defaultFailoverFailures      = 3
	defaultRecoverySuccesses     = 5
	defaultRecoveryMinDwellMin   = 10
	defaultRecoveryAdvantageMs   = 30
	maxConcurrentStickyProbes    = 16
)

// StickyPolicy configures a group's sticky selection state machine inside
// v2raya_core without modifying upstream xray-core's balancing strategies.
type StickyPolicy struct {
	Type             string `json:"type"`
	InitialStickyTag string `json:"initialStickyTag,omitempty"`

	// StickyLeastPing parameters.
	ToleranceMs     *int `json:"toleranceMs,omitempty"`
	ConsecutiveWins int  `json:"consecutiveWins,omitempty"`
	MinDwellMinutes *int `json:"minDwellMinutes,omitempty"`

	// StickyFailover parameters.
	PreferredTag            string `json:"preferredTag,omitempty"`
	ConsecutiveFailures     int    `json:"consecutiveFailures,omitempty"`
	RecoveryMode            string `json:"recoveryMode,omitempty"`
	RecoverySuccesses       int    `json:"recoverySuccesses,omitempty"`
	RecoveryMinDwellMinutes *int   `json:"recoveryMinDwellMinutes,omitempty"`
	RecoveryAdvantageMs     int    `json:"recoveryAdvantageMs,omitempty"`
}

// BalancerGroupState reports the live selected outbound and sticky metadata
// for one balancer group.
type BalancerGroupState struct {
	Tag            string `json:"tag"`
	Strategy       string `json:"strategy,omitempty"`
	SelectedTag    string `json:"selectedTag,omitempty"`
	PrimaryTag     string `json:"primaryTag,omitempty"`
	FailoverActive bool   `json:"failoverActive,omitempty"`
	StickySince    int64  `json:"stickySince,omitempty"`
}

// ProbeSample is the single-round probe outcome for one member outbound.
type ProbeSample struct {
	Tag     string
	OK      bool
	DelayMs int64
}

type stickyNodeState struct {
	hasSucceeded         bool
	alive                bool
	lastRoundOK          bool
	lastDelayMs          int64
	consecutiveSuccesses int
	consecutiveFailures  int
	totalProbes          int64
	totalFails           int64
	lastTryTime          time.Time
	lastSeenTime         time.Time
}

type normalizedStickyPolicy struct {
	strategy                string
	initialStickyTag        string
	toleranceMs             int64
	consecutiveWins         int
	minDwell                time.Duration
	preferredTag            string
	failThreshold           int
	recoveryMode            string
	recoverySuccesses       int
	recoveryMinDwell        time.Duration
	recoveryAdvantageMs     int64
}

func normalizeStickyPolicy(raw StickyPolicy) normalizedStickyPolicy {
	strategy := strings.ToLower(strings.TrimSpace(raw.Type))
	p := normalizedStickyPolicy{
		strategy:         strategy,
		initialStickyTag: strings.TrimSpace(raw.InitialStickyTag),
		preferredTag:     strings.TrimSpace(raw.PreferredTag),
	}

	if strategy == PolicyStickyFailover {
		p.failThreshold = raw.ConsecutiveFailures
		if p.failThreshold < 1 {
			p.failThreshold = defaultFailoverFailures
		}
		switch strings.ToLower(strings.TrimSpace(raw.RecoveryMode)) {
		case RecoveryKeep, RecoveryReturn, RecoveryFaster:
			p.recoveryMode = strings.ToLower(strings.TrimSpace(raw.RecoveryMode))
		default:
			if p.preferredTag != "" {
				p.recoveryMode = RecoveryReturn
			} else {
				p.recoveryMode = RecoveryKeep
			}
		}
		p.recoverySuccesses = raw.RecoverySuccesses
		if p.recoverySuccesses < 1 {
			p.recoverySuccesses = defaultRecoverySuccesses
		}
		minDwellMin := defaultRecoveryMinDwellMin
		if raw.RecoveryMinDwellMinutes != nil && *raw.RecoveryMinDwellMinutes >= 0 {
			minDwellMin = *raw.RecoveryMinDwellMinutes
		}
		p.recoveryMinDwell = time.Duration(minDwellMin) * time.Minute
		adv := raw.RecoveryAdvantageMs
		if adv < 1 {
			adv = defaultRecoveryAdvantageMs
		}
		p.recoveryAdvantageMs = int64(adv)
		return p
	}

	// Default to stickyleastping.
	p.strategy = PolicyStickyLeastPing
	p.failThreshold = defaultStickyLeastPingFails
	tol := defaultStickyToleranceMs
	if raw.ToleranceMs != nil && *raw.ToleranceMs >= 0 {
		tol = *raw.ToleranceMs
	}
	p.toleranceMs = int64(tol)
	p.consecutiveWins = raw.ConsecutiveWins
	if p.consecutiveWins < 1 {
		p.consecutiveWins = defaultStickyConsecutiveWins
	}
	minDwellMin := defaultStickyMinDwellMinutes
	if raw.MinDwellMinutes != nil && *raw.MinDwellMinutes >= 0 {
		minDwellMin = *raw.MinDwellMinutes
	}
	p.minDwell = time.Duration(minDwellMin) * time.Minute
	return p
}

// stickyEngine implements the deterministic state machine for both
// stickyleastping and stickyfailover strategies.
type stickyEngine struct {
	tag    string
	policy normalizedStickyPolicy

	nodes       map[string]*stickyNodeState
	winStreaks  map[string]int
	initialized bool
	current     string
	primaryTag  string
	onBackup    bool
	switchedAt  time.Time
}

func newStickyEngine(tag string, raw StickyPolicy) *stickyEngine {
	return &stickyEngine{
		tag:        tag,
		policy:     normalizeStickyPolicy(raw),
		nodes:      make(map[string]*stickyNodeState),
		winStreaks: make(map[string]int),
	}
}

func (e *stickyEngine) clearWinStreaks() {
	for k := range e.winStreaks {
		delete(e.winStreaks, k)
	}
}

func (e *stickyEngine) fastestHealthy(orderedTags []string, exclude string) string {
	var bestTag string
	var bestDelay int64
	found := false
	for _, tag := range orderedTags {
		if tag == exclude {
			continue
		}
		n := e.nodes[tag]
		if n == nil || !n.lastRoundOK {
			continue
		}
		if !found || n.lastDelayMs < bestDelay {
			bestTag = tag
			bestDelay = n.lastDelayMs
			found = true
		}
	}
	if found {
		return bestTag
	}
	// Fallback to any alive node with a prior valid sample if none succeeded this round.
	for _, tag := range orderedTags {
		if tag == exclude {
			continue
		}
		n := e.nodes[tag]
		if n == nil || !n.alive || !n.hasSucceeded {
			continue
		}
		if !found || n.lastDelayMs < bestDelay {
			bestTag = tag
			bestDelay = n.lastDelayMs
			found = true
		}
	}
	return bestTag
}

func leadsByTolerance(currentDelay, candidateDelay, toleranceMs int64) bool {
	if toleranceMs <= 0 {
		return candidateDelay < currentDelay
	}
	return currentDelay-candidateDelay > toleranceMs
}

// Evaluate ingests one probe round's results and returns the selected outbound
// tag (empty when all members are unavailable), whether the selection changed,
// and a short machine-readable reason when a transition occurred.
func (e *stickyEngine) Evaluate(samples []ProbeSample, now time.Time) (selected string, changed bool, reason string) {
	prev := e.current

	orderedTags := make([]string, 0, len(samples))
	present := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		if s.Tag == "" {
			continue
		}
		if _, dup := present[s.Tag]; dup {
			continue
		}
		present[s.Tag] = struct{}{}
		orderedTags = append(orderedTags, s.Tag)

		n := e.nodes[s.Tag]
		if n == nil {
			n = &stickyNodeState{}
			e.nodes[s.Tag] = n
		}
		n.lastTryTime = now
		n.lastRoundOK = s.OK
		n.totalProbes++
		if s.OK {
			n.hasSucceeded = true
			n.consecutiveSuccesses++
			n.consecutiveFailures = 0
			n.lastDelayMs = s.DelayMs
			n.lastSeenTime = now
			n.alive = true
		} else {
			n.consecutiveSuccesses = 0
			n.consecutiveFailures++
			n.totalFails++
			if !n.hasSucceeded || n.consecutiveFailures >= e.policy.failThreshold {
				n.alive = false
			}
		}
	}

	// Prune removed tags.
	for tag := range e.nodes {
		if _, ok := present[tag]; !ok {
			delete(e.nodes, tag)
			delete(e.winStreaks, tag)
		}
	}
	if e.current != "" {
		if _, ok := present[e.current]; !ok {
			e.current = ""
		}
	}

	if e.policy.strategy == PolicyStickyFailover {
		reason = e.evaluateFailover(orderedTags, present, now)
	} else {
		reason = e.evaluateStickyLeastPing(orderedTags, now)
	}

	return e.current, e.current != prev, reason
}

func (e *stickyEngine) evaluateStickyLeastPing(orderedTags []string, now time.Time) string {
	// Initial selection or recovery from all-dead.
	if e.current == "" {
		if !e.initialized && e.policy.initialStickyTag != "" {
			if n := e.nodes[e.policy.initialStickyTag]; n != nil && n.lastRoundOK {
				e.current = e.policy.initialStickyTag
				e.switchedAt = now
				e.initialized = true
				e.clearWinStreaks()
				return "restore-sticky"
			}
		}
		if best := e.fastestHealthy(orderedTags, ""); best != "" {
			e.current = best
			e.switchedAt = now
			e.initialized = true
			e.clearWinStreaks()
			return "initial-fastest"
		}
		return ""
	}

	cur := e.nodes[e.current]
	// Current node died -> immediate failover ignoring dwell time and win streaks.
	if cur == nil || !cur.alive {
		e.clearWinStreaks()
		if best := e.fastestHealthy(orderedTags, e.current); best != "" {
			e.current = best
			e.switchedAt = now
			return "failover"
		}
		e.current = ""
		e.switchedAt = now
		return "all-dead"
	}

	// Current node is alive: only compare latency when current succeeded this round.
	if !cur.lastRoundOK {
		return ""
	}

	for _, tag := range orderedTags {
		if tag == e.current {
			e.winStreaks[tag] = 0
			continue
		}
		cand := e.nodes[tag]
		if cand != nil && cand.lastRoundOK && leadsByTolerance(cur.lastDelayMs, cand.lastDelayMs, e.policy.toleranceMs) {
			e.winStreaks[tag]++
		} else {
			e.winStreaks[tag] = 0
		}
	}

	dwellOK := e.policy.minDwell <= 0 || now.Sub(e.switchedAt) >= e.policy.minDwell
	if !dwellOK {
		return ""
	}

	var winner string
	var winnerDelay int64
	for _, tag := range orderedTags {
		if tag == e.current {
			continue
		}
		cand := e.nodes[tag]
		if cand == nil || !cand.lastRoundOK {
			continue
		}
		if e.winStreaks[tag] >= e.policy.consecutiveWins {
			if winner == "" || cand.lastDelayMs < winnerDelay {
				winner = tag
				winnerDelay = cand.lastDelayMs
			}
		}
	}
	if winner != "" {
		e.current = winner
		e.switchedAt = now
		e.clearWinStreaks()
		return "better-candidate"
	}
	return ""
}

func (e *stickyEngine) evaluateFailover(orderedTags []string, present map[string]struct{}, now time.Time) string {
	preferredTag := e.policy.preferredTag
	if preferredTag != "" {
		if _, ok := present[preferredTag]; !ok {
			preferredTag = ""
		}
	}
	if preferredTag != "" {
		e.primaryTag = preferredTag
	} else if e.primaryTag != "" {
		if _, ok := present[e.primaryTag]; !ok {
			e.primaryTag = ""
		}
	}

	// Initial selection or recovery from all-dead.
	if e.current == "" {
		if preferredTag != "" {
			if !e.initialized && e.policy.recoveryMode == RecoveryKeep &&
				e.policy.initialStickyTag != "" && e.policy.initialStickyTag != preferredTag {
				if n := e.nodes[e.policy.initialStickyTag]; n != nil && n.lastRoundOK {
					e.current = e.policy.initialStickyTag
					e.onBackup = true
					e.switchedAt = now
					e.initialized = true
					return "restore-sticky"
				}
			}
			if n := e.nodes[preferredTag]; n != nil && n.lastRoundOK {
				e.current = preferredTag
				e.onBackup = false
				e.switchedAt = now
				e.initialized = true
				return "preferred"
			}
			if best := e.fastestHealthy(orderedTags, ""); best != "" {
				e.current = best
				e.onBackup = best != e.primaryTag
				e.switchedAt = now
				e.initialized = true
				return "preferred-unavailable-backup"
			}
			return ""
		}

		// Auto preferred mode.
		if !e.initialized && e.policy.initialStickyTag != "" {
			if n := e.nodes[e.policy.initialStickyTag]; n != nil && n.lastRoundOK {
				e.current = e.policy.initialStickyTag
				e.primaryTag = e.policy.initialStickyTag
				e.onBackup = false
				e.switchedAt = now
				e.initialized = true
				return "restore-sticky"
			}
		}
		if best := e.fastestHealthy(orderedTags, ""); best != "" {
			e.current = best
			if e.primaryTag == "" {
				e.primaryTag = best
			}
			e.onBackup = best != e.primaryTag
			e.switchedAt = now
			e.initialized = true
			return "initial-fastest"
		}
		return ""
	}

	cur := e.nodes[e.current]
	// Current failed threshold reached -> immediate failover bypassing dwell time.
	if cur == nil || !cur.alive {
		if best := e.fastestHealthy(orderedTags, e.current); best != "" {
			e.current = best
			e.onBackup = e.primaryTag != "" && best != e.primaryTag
			e.switchedAt = now
			return "failover"
		}
		e.current = ""
		e.onBackup = false
		e.switchedAt = now
		return "all-dead"
	}

	// Current is healthy: never switch due to latency alone; check recovery policy if on backup.
	if !e.onBackup || e.primaryTag == "" || e.primaryTag == e.current {
		return ""
	}
	if e.policy.recoveryMode != RecoveryReturn && e.policy.recoveryMode != RecoveryFaster {
		return ""
	}
	pri := e.nodes[e.primaryTag]
	if pri == nil || !pri.lastRoundOK || pri.consecutiveSuccesses < e.policy.recoverySuccesses {
		return ""
	}
	if e.policy.recoveryMinDwell > 0 && now.Sub(e.switchedAt) < e.policy.recoveryMinDwell {
		return ""
	}
	if e.policy.recoveryMode == RecoveryFaster {
		if !cur.lastRoundOK || cur.lastDelayMs-pri.lastDelayMs < e.policy.recoveryAdvantageMs {
			return ""
		}
	}
	e.current = e.primaryTag
	e.onBackup = false
	e.switchedAt = now
	return "recovery-return"
}

func (e *stickyEngine) State() BalancerGroupState {
	st := BalancerGroupState{
		Tag:            e.tag,
		Strategy:       e.policy.strategy,
		SelectedTag:    e.current,
		PrimaryTag:     e.primaryTag,
		FailoverActive: e.onBackup && e.current != "",
	}
	if !e.switchedAt.IsZero() && e.current != "" {
		st.StickySince = e.switchedAt.Unix()
	}
	return st
}

func (e *stickyEngine) Observation() []*xray_obs.OutboundStatus {
	out := make([]*xray_obs.OutboundStatus, 0, len(e.nodes))
	for tag, n := range e.nodes {
		delay := int64(0)
		if n.alive && n.hasSucceeded {
			delay = n.lastDelayMs
		}
		var lastSeen, lastTry int64
		if !n.lastSeenTime.IsZero() {
			lastSeen = n.lastSeenTime.Unix()
		}
		if !n.lastTryTime.IsZero() {
			lastTry = n.lastTryTime.Unix()
		}
		var hpAll, hpFail int64
		if n.lastTryTime.IsZero() {
			hpAll, hpFail = 0, 0
		} else if n.alive {
			hpAll, hpFail = 1, 0
		} else {
			hpAll = int64(n.consecutiveFailures)
			if hpAll < 1 {
				hpAll = 1
			}
			hpFail = hpAll
		}
		out = append(out, &xray_obs.OutboundStatus{
			Alive:        n.alive,
			Delay:        delay,
			OutboundTag:  tag,
			LastSeenTime: lastSeen,
			LastTryTime:  lastTry,
			HealthPing: &xray_obs.HealthPingMeasurementResult{
				All:     hpAll,
				Fail:    hpFail,
				Average: int64(time.Duration(delay) * time.Millisecond),
			},
		})
	}
	return out
}

// stickyObserver implements extension.Observatory for a single balancer group
// configured with stickyleastping or stickyfailover. It performs synchronized
// round-based HTTP probes over tagged.Dialer and applies the sticky engine's
// chosen target to the router's balancer override without restarting the core.
type probeTagCtxKey struct{}

type stickyObserver struct {
	ctx             context.Context
	tag             string
	probeURL        string
	probeInterval   time.Duration
	probeTimeout    time.Duration
	startDelay      time.Duration
	subjectSelector []string

	ohm        outbound.Manager
	dispatcher routing.Dispatcher

	routerMu sync.RWMutex
	router   routing.Router

	mu       sync.Mutex
	engine   *stickyEngine
	nowFn    func() time.Time
	cancel   context.CancelFunc
	loopDone chan struct{}
	started  bool

	clientMu    sync.Mutex
	probeClient *http.Client
	dialFn      func(ctx context.Context, dest net.Destination, tag string) (net.Conn, error)
}

func newStickyObserver(ctx context.Context, obs *ObserverConfig, policy StickyPolicy) (*stickyObserver, error) {
	var outboundManager outbound.Manager
	var dispatcher routing.Dispatcher
	if err := core.RequireFeatures(ctx, func(om outbound.Manager, rd routing.Dispatcher) {
		outboundManager = om
		dispatcher = rd
	}); err != nil {
		return nil, errors.New("Cannot get depended features").Base(err)
	}

	probeURL := strings.TrimSpace(obs.GetProbeUrl())
	if probeURL == "" {
		probeURL = defaultStickyProbeURL
	}
	interval := time.Duration(obs.GetProbeInterval())
	if interval <= 0 {
		interval = defaultStickyProbeInterval
	} else if interval < time.Second {
		interval = time.Second
	}

	so := &stickyObserver{
		ctx:             ctx,
		tag:             obs.GetTag(),
		probeURL:        probeURL,
		probeInterval:   interval,
		probeTimeout:    defaultStickyProbeTimeout,
		subjectSelector: append([]string(nil), obs.GetSubjectSelector()...),
		ohm:             outboundManager,
		dispatcher:      dispatcher,
		engine:          newStickyEngine(obs.GetTag(), policy),
		nowFn:           time.Now,
	}
	_ = core.OptionalFeatures(ctx, func(r routing.Router) {
		so.routerMu.Lock()
		so.router = r
		so.routerMu.Unlock()
	})
	return so, nil
}

func (o *stickyObserver) Type() interface{} {
	return extension.ObservatoryType()
}

func (o *stickyObserver) Start() error {
	o.mu.Lock()
	if o.started || len(o.subjectSelector) == 0 {
		o.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(o.ctx)
	done := make(chan struct{})
	o.cancel = cancel
	o.loopDone = done
	o.started = true
	delay := o.startDelay
	o.mu.Unlock()

	go func() {
		defer close(done)
		if delay > 0 {
			stagger := time.NewTimer(delay)
			select {
			case <-runCtx.Done():
				stagger.Stop()
				return
			case <-stagger.C:
			}
		}
		o.runRound(runCtx, nil)
		// Post-round timer guarantees a minimum probeInterval rest between rounds so
		// slow/dead nodes cannot collapse probing into 100%-duty continuous loops.
		timer := time.NewTimer(o.probeInterval)
		defer timer.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-timer.C:
				o.runRound(runCtx, nil)
				timer.Reset(o.probeInterval)
			}
		}
	}()
	return nil
}

func (o *stickyObserver) Close() error {
	o.mu.Lock()
	cancel := o.cancel
	done := o.loopDone
	o.cancel = nil
	o.started = false
	o.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	o.clearProbeClients()
	return nil
}

func (o *stickyObserver) clearProbeClients() {
	o.clientMu.Lock()
	c := o.probeClient
	o.probeClient = nil
	o.clientMu.Unlock()
	if c != nil {
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func (o *stickyObserver) getProbeClient() *http.Client {
	o.clientMu.Lock()
	defer o.clientMu.Unlock()
	if o.probeClient != nil {
		return o.probeClient
	}
	tr := &http.Transport{
		// Keep probes cold so every round measures a fresh handshake/RTT and leaves no idle sockets,
		// while sharing one transport + TLS session cache across all tags to avoid N transports and
		// repeated X.509 certificate verification CPU on ARM routers.
		DisableKeepAlives:  true,
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			ClientSessionCache: tls.NewLRUClientSessionCache(64),
		},
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			tag, _ := dialCtx.Value(probeTagCtxKey{}).(string)
			dest, err := net.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			if o.dialFn != nil {
				return o.dialFn(dialCtx, dest, tag)
			}
			return tagged.Dialer(dialCtx, o.dispatcher, dest, tag)
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	o.probeClient = client
	return client
}

func (o *stickyObserver) GetObservation(_ context.Context) (proto.Message, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return &xray_obs.ObservationResult{Status: o.engine.Observation()}, nil
}

func (o *stickyObserver) State() BalancerGroupState {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.engine.State()
}

// Check executes a single deterministic probe round synchronously (used by tests).
func (o *stickyObserver) Check(tags []string) {
	o.runRound(o.ctx, tags)
}

func (o *stickyObserver) selectTags() []string {
	hs, ok := o.ohm.(outbound.HandlerSelector)
	if !ok {
		return nil
	}
	return hs.Select(o.subjectSelector)
}

func prioritizeProbeTags(tags []string, current, preferred string) []string {
	if len(tags) <= 1 || (current == "" && preferred == "") {
		return tags
	}
	ordered := make([]string, 0, len(tags))
	added := func(t string) bool {
		for _, x := range ordered {
			if x == t {
				return true
			}
		}
		return false
	}
	for _, want := range []string{current, preferred} {
		if want == "" {
			continue
		}
		for _, t := range tags {
			if t == want && !added(t) {
				ordered = append(ordered, t)
				break
			}
		}
	}
	for _, t := range tags {
		if !added(t) {
			ordered = append(ordered, t)
		}
	}
	return ordered
}

func (o *stickyObserver) runRound(ctx context.Context, explicitTags []string) {
	tags := explicitTags
	if len(tags) == 0 {
		tags = o.selectTags()
	}
	if len(tags) == 0 {
		return
	}

	// Snapshot active/preferred state so we probe critical nodes first and can apply an
	// early provisional override on cold start or emergency failure without waiting on
	// dead sibling nodes hitting 5s timeouts.
	o.mu.Lock()
	curTag := ""
	prefTag := ""
	curAtFailThreshold := false
	if o.engine != nil {
		curTag = o.engine.current
		prefTag = o.engine.policy.preferredTag
		if curTag != "" {
			if ns := o.engine.nodes[curTag]; ns != nil {
				threshold := o.engine.policy.failThreshold
				if threshold < 1 {
					threshold = defaultStickyLeastPingFails
				}
				curAtFailThreshold = ns.consecutiveFailures+1 >= threshold
			}
		}
	}
	o.mu.Unlock()

	probeOrder := prioritizeProbeTags(tags, curTag, prefTag)
	// Map probeOrder index back to original tags index so engine.Evaluate sees deterministic input order.
	tagIndex := make(map[string]int, len(tags))
	for i, t := range tags {
		tagIndex[t] = i
	}

	samples := make([]ProbeSample, len(tags))
	workers := len(probeOrder)
	if workers > maxConcurrentStickyProbes {
		workers = maxConcurrentStickyProbes
	}
	var (
		nextIdx           atomic.Int64
		provisionalMu     sync.Mutex
		currentFailed     bool
		firstHealthyTag   string
		provisionalTarget string
	)
	maybeApplyProvisional := func(tag string, ok bool) {
		if o.engine == nil {
			return
		}
		provisionalMu.Lock()
		var target, reason string
		if curTag == "" {
			if ok && provisionalTarget == "" {
				provisionalTarget = tag
				target, reason = tag, "provisional cold-start healthy node"
			}
		} else if curAtFailThreshold && provisionalTarget == "" {
			if tag == curTag && !ok {
				currentFailed = true
				if firstHealthyTag != "" {
					provisionalTarget = firstHealthyTag
					target, reason = firstHealthyTag, "provisional early failover"
				}
			} else if tag != curTag && ok {
				if firstHealthyTag == "" {
					firstHealthyTag = tag
				}
				if currentFailed {
					provisionalTarget = tag
					target, reason = tag, "provisional early failover"
				}
			}
		}
		provisionalMu.Unlock()
		if target != "" {
			o.applyOverride(target, reason)
		}
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(probeOrder) {
					return
				}
				outboundTag := probeOrder[idx]
				delayMs, ok := o.probeTag(ctx, outboundTag)
				samples[tagIndex[outboundTag]] = ProbeSample{
					Tag:     outboundTag,
					OK:      ok,
					DelayMs: delayMs,
				}
				maybeApplyProvisional(outboundTag, ok)
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	o.mu.Lock()
	now := o.nowFn()
	selected, changed, reason := o.engine.Evaluate(samples, now)
	o.mu.Unlock()

	if changed || (provisionalTarget != "" && selected != "" && selected != provisionalTarget) {
		o.applyOverride(selected, reason)
	}
}

func (o *stickyObserver) applyOverride(target, reason string) {
	o.routerMu.RLock()
	r := o.router
	o.routerMu.RUnlock()
	if r == nil {
		return
	}
	overrider, ok := r.(routing.BalancerOverrider)
	if !ok {
		return
	}
	if err := overrider.SetOverrideTarget(o.tag, target); err != nil {
		errors.LogWarning(o.ctx, "v2raya-core: failed to set sticky override for group ", o.tag, " -> ", target, ": ", err)
		return
	}
	errors.LogInfo(o.ctx, "v2raya-core: sticky balancer [", o.tag, "] target -> [", target, "] (", reason, ")")
}

func (o *stickyObserver) probeTag(ctx context.Context, tag string) (int64, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, o.probeTimeout)
	defer cancel()
	probeCtx = context.WithValue(probeCtx, probeTagCtxKey{}, tag)

	client := o.getProbeClient()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, o.probeURL, nil)
	if err != nil {
		return 0, false
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	_ = resp.Body.Close()
	delay := time.Since(start).Milliseconds()
	if delay < 1 {
		delay = 1
	}
	return delay, true
}

func parseStickyPolicyJSON(raw []byte) (*StickyPolicy, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var p StickyPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.Type) == "" {
		return nil, nil
	}
	return &p, nil
}
