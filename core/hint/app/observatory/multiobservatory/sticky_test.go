package multiobservatory

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
)

func intRef(v int) *int { return &v }

func TestStickyLeastPingStateMachine(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	t.Run("tolerance consecutive wins dwell and immediate failover", func(t *testing.T) {
		e := newStickyEngine("proxy", StickyPolicy{
			Type:            PolicyStickyLeastPing,
			ToleranceMs:     intRef(30),
			ConsecutiveWins: 3,
			MinDwellMinutes: intRef(10),
		})

		// Round 1: pick fastest healthy (n1=96ms vs n2=98ms).
		sel, changed, _ := e.Evaluate([]ProbeSample{
			{Tag: "n1", OK: true, DelayMs: 96},
			{Tag: "n2", OK: true, DelayMs: 98},
			{Tag: "n3", OK: true, DelayMs: 110},
		}, t0)
		if sel != "n1" || !changed {
			t.Fatalf("round 1: got (%q, %v), want (n1, true)", sel, changed)
		}

		// Minor oscillation within 30ms tolerance (including exact 30ms boundary): never switches.
		for i := 1; i <= 15; i++ {
			ts := t0.Add(time.Duration(i) * time.Minute)
			sel, changed, _ = e.Evaluate([]ProbeSample{
				{Tag: "n1", OK: true, DelayMs: 120},
				{Tag: "n2", OK: true, DelayMs: 90}, // diff == 30, must exceed tolerance (> 30)
				{Tag: "n3", OK: true, DelayMs: 95},
			}, ts)
			if sel != "n1" || changed {
				t.Fatalf("boundary round %d: unexpectedly switched to %q", i, sel)
			}
		}

		// n2 leads by 40ms for 2 rounds then loses streak on round 3 -> no switch.
		ts := t0.Add(20 * time.Minute)
		e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 150}, {Tag: "n2", OK: true, DelayMs: 100}}, ts)
		e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 150}, {Tag: "n2", OK: true, DelayMs: 100}}, ts.Add(time.Minute))
		sel, changed, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 120}, {Tag: "n2", OK: true, DelayMs: 100}}, ts.Add(2*time.Minute))
		if sel != "n1" || changed {
			t.Fatalf("interrupted streak switched unexpectedly to %q", sel)
		}

		// n2 leads by >30ms for 3 consecutive rounds after dwell -> switches on 3rd round.
		ts = ts.Add(3 * time.Minute)
		for i := range 2 {
			sel, changed, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 180}, {Tag: "n2", OK: true, DelayMs: 96}}, ts.Add(time.Duration(i)*time.Minute))
			if sel != "n1" || changed {
				t.Fatalf("lead round %d switched too early to %q", i+1, sel)
			}
		}
		sel, changed, reason := e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 180}, {Tag: "n2", OK: true, DelayMs: 96}}, ts.Add(2*time.Minute))
		if sel != "n2" || !changed || reason != "better-candidate" {
			t.Fatalf("3rd consecutive lead: got (%q, %v, %q), want (n2, true, better-candidate)", sel, changed, reason)
		}

		// Immediately after switching to n2 (inside 10m dwell), n1 is 60ms faster for 4 rounds -> blocked by dwell!
		switchTime := ts.Add(2 * time.Minute)
		for i := 1; i <= 4; i++ {
			sel, changed, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 50}, {Tag: "n2", OK: true, DelayMs: 120}}, switchTime.Add(time.Duration(i)*time.Minute))
			if sel != "n2" || changed {
				t.Fatalf("dwell round %d switched early to %q", i, sel)
			}
		}

		// Current node n2 fails 2 times -> stays on n2 (transient drop tolerance); 3rd failure -> immediate failover bypassing dwell!
		failStart := switchTime.Add(5 * time.Minute)
		for i := range 2 {
			sel, changed, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 50}, {Tag: "n2", OK: false}}, failStart.Add(time.Duration(i)*10*time.Second))
			if sel != "n2" || changed {
				t.Fatalf("transient fail %d failed over too early to %q", i+1, sel)
			}
		}
		sel, changed, reason = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 50}, {Tag: "n2", OK: false}}, failStart.Add(20*time.Second))
		if sel != "n1" || !changed || reason != "failover" {
			t.Fatalf("3rd failure: got (%q, %v, %q), want (n1, true, failover)", sel, changed, reason)
		}
	})

	t.Run("restores initial sticky node and handles zero tolerance and zero dwell", func(t *testing.T) {
		e := newStickyEngine("proxy", StickyPolicy{
			Type:             PolicyStickyLeastPing,
			InitialStickyTag: "n2",
			ToleranceMs:      intRef(0),
			ConsecutiveWins:  2,
			MinDwellMinutes:  intRef(0),
		})
		// Restores n2 even though n1 is faster on initial round.
		sel, changed, reason := e.Evaluate([]ProbeSample{
			{Tag: "n1", OK: true, DelayMs: 50},
			{Tag: "n2", OK: true, DelayMs: 100},
		}, t0)
		if sel != "n2" || !changed || reason != "restore-sticky" {
			t.Fatalf("initial sticky restore: got (%q, %v, %q)", sel, changed, reason)
		}
		// With tolerance=0 and minDwell=0, 2 consecutive strictly-lower rounds switch to n1.
		sel, _, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 99}, {Tag: "n2", OK: true, DelayMs: 100}}, t0.Add(time.Second))
		if sel != "n2" {
			t.Fatalf("switched on 1st lead with wins=2: %q", sel)
		}
		sel, changed, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 99}, {Tag: "n2", OK: true, DelayMs: 100}}, t0.Add(2*time.Second))
		if sel != "n1" || !changed {
			t.Fatalf("expected switch to n1 on 2nd strictly lower round, got %q", sel)
		}
	})
}

func TestStickyFailoverStateMachine(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	t.Run("auto preferred with keep recovery never switches on latency or primary recovery", func(t *testing.T) {
		e := newStickyEngine("proxy", StickyPolicy{
			Type:                PolicyStickyFailover,
			ConsecutiveFailures: 2,
			RecoveryMode:        RecoveryKeep,
		})
		sel, _, _ := e.Evaluate([]ProbeSample{
			{Tag: "n1", OK: true, DelayMs: 80},
			{Tag: "n2", OK: true, DelayMs: 120},
		}, t0)
		if sel != "n1" {
			t.Fatalf("initial pick = %q, want n1", sel)
		}
		// Latency degrades badly (80ms -> 600ms) -> never switches.
		sel, changed, _ := e.Evaluate([]ProbeSample{
			{Tag: "n1", OK: true, DelayMs: 600},
			{Tag: "n2", OK: true, DelayMs: 50},
		}, t0.Add(30*time.Minute))
		if sel != "n1" || changed {
			t.Fatalf("latency drift caused failover to %q", sel)
		}
		// 1 failure then 1 success resets failure count.
		e.Evaluate([]ProbeSample{{Tag: "n1", OK: false}, {Tag: "n2", OK: true, DelayMs: 50}}, t0.Add(31*time.Minute))
		sel, _, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 600}, {Tag: "n2", OK: true, DelayMs: 50}}, t0.Add(32*time.Minute))
		if sel != "n1" {
			t.Fatalf("single transient failure caused failover to %q", sel)
		}
		// 2 consecutive failures -> failover to n2.
		e.Evaluate([]ProbeSample{{Tag: "n1", OK: false}, {Tag: "n2", OK: true, DelayMs: 90}}, t0.Add(33*time.Minute))
		sel, changed, reason := e.Evaluate([]ProbeSample{{Tag: "n1", OK: false}, {Tag: "n2", OK: true, DelayMs: 90}}, t0.Add(34*time.Minute))
		if sel != "n2" || !changed || reason != "failover" {
			t.Fatalf("failover = (%q, %v, %q), want (n2, true, failover)", sel, changed, reason)
		}
		// n1 recovers much faster for 10 rounds -> recovery=keep stays on n2.
		for i := 1; i <= 10; i++ {
			sel, changed, _ = e.Evaluate([]ProbeSample{{Tag: "n1", OK: true, DelayMs: 30}, {Tag: "n2", OK: true, DelayMs: 200}}, t0.Add(time.Duration(34+i*5)*time.Minute))
			if sel != "n2" || changed {
				t.Fatalf("keep mode switched back on round %d to %q", i, sel)
			}
		}
	})

	t.Run("manual preferred with return recovery honors consecutive successes and min dwell", func(t *testing.T) {
		e := newStickyEngine("proxy", StickyPolicy{
			Type:                    PolicyStickyFailover,
			PreferredTag:            "iepl",
			ConsecutiveFailures:     1,
			RecoveryMode:            RecoveryReturn,
			RecoverySuccesses:       3,
			RecoveryMinDwellMinutes: intRef(10),
		})
		// Picks manual preferred even when bgp is faster.
		sel, _, _ := e.Evaluate([]ProbeSample{
			{Tag: "bgp", OK: true, DelayMs: 60},
			{Tag: "iepl", OK: true, DelayMs: 90},
		}, t0)
		if sel != "iepl" {
			t.Fatalf("expected manual preferred iepl, got %q", sel)
		}
		// 1 failure fails over immediately to bgp.
		failAt := t0.Add(time.Minute)
		sel, _, _ = e.Evaluate([]ProbeSample{
			{Tag: "bgp", OK: true, DelayMs: 180},
			{Tag: "iepl", OK: false},
		}, failAt)
		if sel != "bgp" || !e.State().FailoverActive {
			t.Fatalf("expected failover to bgp, got %+v", e.State())
		}
		// iepl succeeds 3 times inside 10m dwell -> stays on bgp.
		for i := 1; i <= 3; i++ {
			sel, _, _ = e.Evaluate([]ProbeSample{
				{Tag: "bgp", OK: true, DelayMs: 180},
				{Tag: "iepl", OK: true, DelayMs: 65},
			}, failAt.Add(time.Duration(i)*time.Minute))
			if sel != "bgp" {
				t.Fatalf("returned before dwell on round %d: %q", i, sel)
			}
		}
		// iepl fails once at minute 9, resetting consecutive recovery successes.
		e.Evaluate([]ProbeSample{{Tag: "bgp", OK: true, DelayMs: 180}, {Tag: "iepl", OK: false}}, failAt.Add(9*time.Minute))
		// Past 10m dwell: needs 3 fresh consecutive successes.
		for i := range 2 {
			sel, _, _ = e.Evaluate([]ProbeSample{
				{Tag: "bgp", OK: true, DelayMs: 180},
				{Tag: "iepl", OK: true, DelayMs: 65},
			}, failAt.Add(time.Duration(11+i)*time.Minute))
			if sel != "bgp" {
				t.Fatalf("returned before 3 consecutive successes: %q", sel)
			}
		}
		sel, changed, reason := e.Evaluate([]ProbeSample{
			{Tag: "bgp", OK: true, DelayMs: 180},
			{Tag: "iepl", OK: true, DelayMs: 65},
		}, failAt.Add(13*time.Minute))
		if sel != "iepl" || !changed || reason != "recovery-return" || e.State().FailoverActive {
			t.Fatalf("expected recovery return to iepl, got (%q, %v, %q, %+v)", sel, changed, reason, e.State())
		}
	})

	t.Run("faster recovery checks latency advantage threshold", func(t *testing.T) {
		e := newStickyEngine("proxy", StickyPolicy{
			Type:                    PolicyStickyFailover,
			PreferredTag:            "iepl",
			ConsecutiveFailures:     1,
			RecoveryMode:            RecoveryFaster,
			RecoverySuccesses:       2,
			RecoveryMinDwellMinutes: intRef(0),
			RecoveryAdvantageMs:     30,
		})
		// iepl down at boot -> starts on bgp backup.
		sel, _, _ := e.Evaluate([]ProbeSample{{Tag: "bgp", OK: true, DelayMs: 120}, {Tag: "iepl", OK: false}}, t0)
		if sel != "bgp" {
			t.Fatalf("expected backup bgp, got %q", sel)
		}
		// iepl recovers with only 29ms advantage -> stays on bgp.
		e.Evaluate([]ProbeSample{{Tag: "bgp", OK: true, DelayMs: 120}, {Tag: "iepl", OK: true, DelayMs: 91}}, t0.Add(time.Minute))
		sel, _, _ = e.Evaluate([]ProbeSample{{Tag: "bgp", OK: true, DelayMs: 120}, {Tag: "iepl", OK: true, DelayMs: 91}}, t0.Add(2*time.Minute))
		if sel != "bgp" {
			t.Fatalf("returned with advantage < 30ms: %q", sel)
		}
		// iepl reaches >= 30ms advantage (120 - 90 == 30) -> returns immediately (already >=2 consecutive successes).
		sel, changed, _ := e.Evaluate([]ProbeSample{{Tag: "bgp", OK: true, DelayMs: 120}, {Tag: "iepl", OK: true, DelayMs: 90}}, t0.Add(3*time.Minute))
		if sel != "iepl" || !changed {
			t.Fatalf("expected return at exact 30ms advantage, got (%q, %v)", sel, changed)
		}
	})
}

func TestStickyLiveXrayCoreRoutingAndOverride(t *testing.T) {
	var delivered atomic.Int64
	data := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivered.Add(1)
		_, _ = io.WriteString(w, "proxied")
	}))
	defer data.Close()

	var delayFirstMs, delaySecondMs atomic.Int64
	delayFirstMs.Store(30)
	delaySecondMs.Store(80)

	newDelayedProxy := func(delayMs *atomic.Int64) (*groupProxy, *httptest.Server) {
		p := &groupProxy{}
		p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p.down.Load() || r.Method != http.MethodConnect {
				http.Error(w, "unavailable", http.StatusBadGateway)
				return
			}
			if d := delayMs.Load(); d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
			upstream, err := net.DialTimeout("tcp", r.Host, time.Second)
			if err != nil {
				http.Error(w, "unavailable", http.StatusBadGateway)
				return
			}
			defer upstream.Close()
			client, buffered, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer client.Close()
			if r.Host == data.Listener.Addr().String() {
				p.requests.Add(1)
			}
			_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() { _, _ = io.Copy(upstream, buffered); _ = upstream.Close() }()
			_, _ = io.Copy(client, upstream)
		}))
		t.Cleanup(p.server.Close)
		return p, p.server
	}

	first, _ := newDelayedProxy(&delayFirstMs)
	second, _ := newDelayedProxy(&delaySecondMs)
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()

	proxyJSON := func(tag string, p *groupProxy) string {
		addr := p.server.Listener.Addr().(*net.TCPAddr)
		return fmt.Sprintf(`{"tag":%q,"protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, tag, addr.Port)
	}
	raw := fmt.Sprintf(`{
		"log":{"loglevel":"none"},
		"outbounds":[{"tag":"direct","protocol":"freedom"},%s,%s,{"tag":"block","protocol":"blackhole"}],
		"routing":{"rules":[{"type":"field","network":"tcp","balancerTag":"group"}],
		"balancers":[{"tag":"group","selector":["node-"],"fallbackTag":"node-first","strategy":{"type":"leastping"}}]}
	}`, proxyJSON("node-first", first), proxyJSON("node-second", second))

	var cfg conf.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	built, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	policyBytes, err := json.Marshal(StickyPolicy{
		Type:            PolicyStickyLeastPing,
		ToleranceMs:     intRef(40),
		ConsecutiveWins: 2,
		MinDwellMinutes: intRef(5),
	})
	if err != nil {
		t.Fatal(err)
	}
	built.App = append(built.App, serial.ToTypedMessage(&Config{Observers: []*ObserverConfig{{
		Tag:             "group",
		ProbeUrl:        probe.URL,
		ProbeInterval:   int64(time.Hour), // driven deterministically via Check()
		SubjectSelector: []string{"node-"},
		PolicyJson:      policyBytes,
	}}}))

	instance, err := xcore.New(built)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}

	observer := instance.GetFeature(extension.ObservatoryType()).(*MultiObservatory)
	so := observer.children["group"].(*stickyObserver)
	var simNowMu sync.Mutex
	simNow := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	advanceNow := func(d time.Duration) {
		simNowMu.Lock()
		simNow = simNow.Add(d)
		simNowMu.Unlock()
	}
	so.mu.Lock()
	so.nowFn = func() time.Time {
		simNowMu.Lock()
		defer simNowMu.Unlock()
		return simNow
	}
	so.mu.Unlock()

	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dest, err := xnet.ParseDestination("tcp:" + address)
		if err != nil {
			return nil, err
		}
		return xcore.Dial(ctx, instance, dest)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	sendReq := func() {
		t.Helper()
		resp, err := client.Get(data.URL)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "proxied" {
			t.Fatalf("unexpected body %q", body)
		}
	}

	// Wait for Start's initial round or run deterministic check; verify node-first wins (30ms < 80ms).
	so.Check([]string{"node-first", "node-second"})
	st, ok := observer.GetBalancerState("group")
	if !ok || st.SelectedTag != "node-first" || st.Strategy != PolicyStickyLeastPing {
		t.Fatalf("unexpected initial state: ok=%v state=%+v", ok, st)
	}
	fBefore := first.requests.Load()
	sendReq()
	sendReq()
	if first.requests.Load() != fBefore+2 {
		t.Fatalf("traffic did not route through sticky node-first")
	}

	// Make node-second slightly faster (15ms faster, within 40ms tolerance): must stay on node-first.
	delayFirstMs.Store(45)
	delaySecondMs.Store(30)
	advanceNow(10 * time.Minute)
	so.Check([]string{"node-first", "node-second"})
	so.Check([]string{"node-first", "node-second"})
	if st, _ := observer.GetBalancerState("group"); st.SelectedTag != "node-first" {
		t.Fatalf("switched within tolerance to %q", st.SelectedTag)
	}

	// Degrade node-first strongly (+140ms) past tolerance for 2 consecutive checks past dwell -> switches to node-second.
	delayFirstMs.Store(170)
	delaySecondMs.Store(10)
	advanceNow(time.Minute)
	so.Check([]string{"node-first", "node-second"})
	advanceNow(time.Minute)
	so.Check([]string{"node-first", "node-second"})
	if st, _ := observer.GetBalancerState("group"); st.SelectedTag != "node-second" {
		t.Fatalf("expected switch to node-second, got %+v", st)
	}
	sBefore := second.requests.Load()
	sendReq()
	sendReq()
	if second.requests.Load() != sBefore+2 {
		t.Fatalf("traffic did not follow override to node-second")
	}

	// Kill node-second immediately inside dwell -> 3 consecutive probe failures trigger immediate failover to node-first.
	second.down.Store(true)
	delayFirstMs.Store(10)
	for range 3 {
		advanceNow(10 * time.Second)
		so.Check([]string{"node-first", "node-second"})
	}
	if st, _ := observer.GetBalancerState("group"); st.SelectedTag != "node-first" {
		t.Fatalf("expected failover to node-first, got %+v", st)
	}
	fBefore = first.requests.Load()
	sendReq()
	if first.requests.Load() != fBefore+1 {
		t.Fatalf("traffic did not fail over to node-first")
	}
}

func TestStickyObserverClientReuseColdConnectionsAndContextIndependence(t *testing.T) {
	var newTCPConns atomic.Int64
	probe := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	probe.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newTCPConns.Add(1)
		}
	}
	probe.Start()
	defer probe.Close()

	var dialCalls atomic.Int64
	so := &stickyObserver{
		ctx:          context.Background(),
		tag:          "group",
		probeURL:     probe.URL,
		probeTimeout: 2 * time.Second,
		engine:       newStickyEngine("group", StickyPolicy{Type: PolicyStickyLeastPing}),
		nowFn:        time.Now,
		dialFn: func(dialCtx context.Context, dest xnet.Destination, tag string) (net.Conn, error) {
			dialCalls.Add(1)
			if err := dialCtx.Err(); err != nil {
				return nil, err
			}
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", dest.NetAddr())
		},
	}

	// Round 1 uses an explicit cancelable context; cancel it right after the round completes.
	ctx1, cancel1 := context.WithCancel(context.Background())
	so.runRound(ctx1, []string{"node-a"})
	cancel1()

	so.clientMu.Lock()
	client1 := so.probeClient
	so.clientMu.Unlock()
	if client1 == nil {
		t.Fatal("expected shared probeClient after round 1")
	}

	// Round 2 must reuse the exact same *http.Client while passing a fresh non-canceled dialCtx
	// and opening a fresh TCP connection (DisableKeepAlives: true).
	so.runRound(context.Background(), []string{"node-a"})

	so.clientMu.Lock()
	client2 := so.probeClient
	so.clientMu.Unlock()
	if client1 != client2 {
		t.Fatal("expected shared probeClient to be reused across rounds")
	}
	if dialCalls.Load() != 2 {
		t.Fatalf("expected 2 cold dials across 2 rounds (DisableKeepAlives), got %d", dialCalls.Load())
	}
	if newTCPConns.Load() != 2 {
		t.Fatalf("expected 2 distinct TCP connections, got %d", newTCPConns.Load())
	}

	if err := so.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	so.clientMu.Lock()
	remaining := so.probeClient
	so.clientMu.Unlock()
	if remaining != nil {
		t.Fatalf("expected Close to clear shared probeClient, got %v", remaining)
	}
}

func TestStickyObserverBoundedConcurrency(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()

	var inFlight atomic.Int64
	var maxInFlight atomic.Int64
	var totalDials atomic.Int64

	so := &stickyObserver{
		ctx:          context.Background(),
		tag:          "large-group",
		probeURL:     probe.URL,
		probeTimeout: 2 * time.Second,
		engine:       newStickyEngine("large-group", StickyPolicy{Type: PolicyStickyLeastPing}),
		nowFn:        time.Now,
		dialFn: func(dialCtx context.Context, dest xnet.Destination, tag string) (net.Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			totalDials.Add(1)
			time.Sleep(15 * time.Millisecond)
			inFlight.Add(-1)
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", dest.NetAddr())
		},
	}
	defer so.Close()

	const numTags = 36
	tags := make([]string, numTags)
	for i := range tags {
		tags[i] = fmt.Sprintf("node-%02d", i)
	}

	so.runRound(context.Background(), tags)

	if got := totalDials.Load(); got != numTags {
		t.Fatalf("expected %d total probes, got %d", numTags, got)
	}
	if peak := maxInFlight.Load(); peak > maxConcurrentStickyProbes {
		t.Fatalf("concurrency exceeded cap %d: peak=%d", maxConcurrentStickyProbes, peak)
	} else if peak < 2 {
		t.Fatalf("expected concurrent probes, got peak=%d", peak)
	}
	if st := so.State(); st.SelectedTag == "" {
		t.Fatalf("expected a selected tag after probing %d healthy nodes", numTags)
	}
}

type fakeOverrideRouter struct {
	routing.Router
	overrides chan string
}

func (r *fakeOverrideRouter) SetOverrideTarget(_ string, target string) error {
	r.overrides <- target
	return nil
}

func (r *fakeOverrideRouter) GetOverrideTarget(string) (string, error) {
	return "", nil
}

func TestStickyObserverNonHOLProvisionalColdStart(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()

	router := &fakeOverrideRouter{overrides: make(chan string, 4)}
	so := &stickyObserver{
		ctx:          context.Background(),
		tag:          "proxy",
		probeURL:     probe.URL,
		probeTimeout: 700 * time.Millisecond,
		router:       router,
		engine:       newStickyEngine("proxy", StickyPolicy{Type: PolicyStickyLeastPing}),
		nowFn:        time.Now,
		dialFn: func(dialCtx context.Context, dest xnet.Destination, tag string) (net.Conn, error) {
			if tag == "node-dead" {
				<-dialCtx.Done()
				return nil, dialCtx.Err()
			}
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", dest.NetAddr())
		},
	}
	defer so.Close()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		so.runRound(context.Background(), []string{"node-dead", "node-fast"})
	}()

	select {
	case target := <-router.overrides:
		if target != "node-fast" {
			t.Fatalf("provisional target = %q, want node-fast", target)
		}
		if elapsed := time.Since(start); elapsed >= 400*time.Millisecond {
			t.Fatalf("provisional override blocked on dead sibling: took %v", elapsed)
		}
	case <-time.After(400 * time.Millisecond):
		t.Fatal("expected provisional override before dead sibling timed out")
	}
	<-done
}


