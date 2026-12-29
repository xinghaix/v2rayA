package v2ray

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/v2fly/v2ray-core/v5/app/observatory/command"
	statscommand "github.com/v2fly/v2ray-core/v5/app/stats/command"
	"google.golang.org/grpc"
)

func TestTrafficProducerSleepsWhenIdleAndWakesOnSubscribe(t *testing.T) {
	var calls atomic.Int32
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.UnknownServiceHandler(func(_ interface{}, stream grpc.ServerStream) error {
		calls.Add(1)
		var request statscommand.QueryStatsRequest
		if err := stream.RecvMsg(&request); err != nil {
			return err
		}
		return stream.SendMsg(&statscommand.QueryStatsResponse{Stat: []*statscommand.Stat{
			{Name: "outbound>>>proxy>>>traffic>>>uplink", Value: 100},
			{Name: "outbound>>>proxy>>>traffic>>>downlink", Value: 200},
		}})
	}))
	t.Cleanup(server.Stop)
	go server.Serve(listener)

	stop := TrafficProducer(listener.Addr().(*net.TCPAddr).Port)
	t.Cleanup(stop)

	// Without any subscriber, no gRPC polls should occur.
	time.Sleep(300 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("TrafficProducer polled %d times with 0 subscribers, want 0", got)
	}

	// Subscribing should wake the producer immediately without waiting a full 1s tick.
	box := ApiFeed.SubscribeMessage("traffic")
	start := time.Now()
	select {
	case msg := <-box.Messages:
		if msg.Product != "traffic" {
			t.Fatalf("product = %q, want traffic", msg.Product)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("TrafficProducer took %v to wake on subscribe, want < 500ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		box.Cancel()
		t.Fatal("timed out waiting for traffic sample after subscribe")
	}

	// Unsubscribing should return the producer to idle sleep after the current sleep cycle.
	box.Cancel()
	time.Sleep(ApiFeedInterval + 200*time.Millisecond)
	afterIdle := calls.Load()
	time.Sleep(ApiFeedInterval + 200*time.Millisecond)
	if delta := calls.Load() - afterIdle; delta != 0 {
		t.Fatalf("TrafficProducer made %d gRPC polls after last subscriber unsubscribed, want 0", delta)
	}
}

func TestObservatoryProducerSleepsWithoutSubOrAutoPinAndWakesOnSubscribe(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	observer := &observatoryTestServer{}
	pb.RegisterObservatoryServiceServer(server, observer)
	t.Cleanup(server.Stop)
	go server.Serve(listener)

	proc := &Process{template: &Template{hasAutoPinCandidates: false}, tag2WhichIndex: map[string]int{}}
	ProcessManager.mu.Lock()
	previous := ProcessManager.p
	ProcessManager.p = proc
	ProcessManager.mu.Unlock()
	t.Cleanup(func() {
		ProcessManager.mu.Lock()
		ProcessManager.p = previous
		ProcessManager.mu.Unlock()
	})

	prevHook := OnObservatoryUpdateHook
	prevNeeded := OnObservatoryHookNeeded
	OnObservatoryUpdateHook = func(string, []OutboundStatus) {}
	OnObservatoryHookNeeded = func(p *Process) bool { return p != nil && p.HasAutoPinCandidates() }
	t.Cleanup(func() {
		OnObservatoryUpdateHook = prevHook
		OnObservatoryHookNeeded = prevNeeded
	})

	stop := observatoryProducer(listener.Addr().(*net.TCPAddr).Port, []string{"proxy"}, 10*time.Second, false)
	t.Cleanup(stop)

	time.Sleep(300 * time.Millisecond)
	if got := observer.calls.Load(); got != 0 {
		t.Fatalf("observatoryProducer polled %d times with 0 subscribers and no auto-pin candidates, want 0", got)
	}

	// Attaching a subscriber wakes the producer immediately.
	box := ApiFeed.SubscribeMessage("observatory")
	t.Cleanup(box.Cancel)
	start := time.Now()
	select {
	case <-box.Messages:
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("observatoryProducer took %v to wake on subscribe, want < 500ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for observatory sample after subscribe")
	}
}

func TestObservatoryProducerBackgroundIntervalWakesEarlyOnSubscribe(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	observer := &observatoryTestServer{}
	pb.RegisterObservatoryServiceServer(server, observer)
	t.Cleanup(server.Stop)
	go server.Serve(listener)

	proc := &Process{template: &Template{hasAutoPinCandidates: true}, tag2WhichIndex: map[string]int{}}
	ProcessManager.mu.Lock()
	previous := ProcessManager.p
	ProcessManager.p = proc
	ProcessManager.mu.Unlock()
	t.Cleanup(func() {
		ProcessManager.mu.Lock()
		ProcessManager.p = previous
		ProcessManager.mu.Unlock()
	})

	hookCalled := make(chan struct{}, 2)
	prevHook := OnObservatoryUpdateHook
	prevNeeded := OnObservatoryHookNeeded
	OnObservatoryUpdateHook = func(string, []OutboundStatus) {
		select {
		case hookCalled <- struct{}{}:
		default:
		}
	}
	OnObservatoryHookNeeded = func(p *Process) bool { return p != nil && p.HasAutoPinCandidates() }
	t.Cleanup(func() {
		OnObservatoryUpdateHook = prevHook
		OnObservatoryHookNeeded = prevNeeded
	})

	stop := observatoryProducer(listener.Addr().(*net.TCPAddr).Port, []string{"proxy"}, 10*time.Second, true)
	t.Cleanup(stop)

	select {
	case <-hookCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected initial background observatory poll for auto-pin candidate")
	}

	// Producer is now sleeping for bgInterval (10s); attaching a subscriber must wake it immediately.
	box := ApiFeed.SubscribeMessage("observatory")
	t.Cleanup(box.Cancel)
	start := time.Now()
	select {
	case <-box.Messages:
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("observatoryProducer took %v to wake from 10s bgInterval, want < 500ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for early wake on subscribe")
	}
}

func TestObservatoryBackgroundIntervalClamping(t *testing.T) {
	cases := []struct {
		probe time.Duration
		want  time.Duration
	}{
		{0, 10 * time.Second},
		{1 * time.Second, 1 * time.Second},
		{6 * time.Second, 3 * time.Second},
		{20 * time.Second, 10 * time.Second},
		{60 * time.Second, 10 * time.Second},
	}
	for _, tc := range cases {
		if got := observatoryBackgroundInterval(tc.probe); got != tc.want {
			t.Errorf("observatoryBackgroundInterval(%v) = %v, want %v", tc.probe, got, tc.want)
		}
	}
}

func TestObservatoryProducerBackgroundStickyPersistenceWithoutSubscribers(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	observer := &observatoryTestServer{}
	pb.RegisterObservatoryServiceServer(server, observer)
	stateSrv := &fakeBalancerStateServer{
		states: map[string]BalancerGroupState{
			"proxy": {
				Tag:         "proxy",
				Strategy:    "stickyleastping",
				SelectedTag: "『jp-02』",
			},
		},
	}
	stateSrv.register(server)
	t.Cleanup(server.Stop)
	go server.Serve(listener)

	proc := &Process{
		template: &Template{
			hasAutoPinCandidates: false,
			GroupStrategies:      map[string]string{"proxy": "stickyleastping"},
			Tag2Link:             map[string]string{"『jp-02』": "socks5://127.0.0.1:1080#jp-02"},
		},
		tag2WhichIndex: map[string]int{},
	}
	ProcessManager.mu.Lock()
	previous := ProcessManager.p
	ProcessManager.p = proc
	ProcessManager.mu.Unlock()
	t.Cleanup(func() {
		ProcessManager.mu.Lock()
		ProcessManager.p = previous
		ProcessManager.mu.Unlock()
	})

	prevHook := OnObservatoryUpdateHook
	prevNeeded := OnObservatoryHookNeeded
	prevBalancer := OnBalancerStateUpdateHook
	OnObservatoryUpdateHook = func(string, []OutboundStatus) {}
	OnObservatoryHookNeeded = func(p *Process) bool { return p != nil && p.HasAutoPinCandidates() }
	gotLink := make(chan string, 2)
	OnBalancerStateUpdateHook = func(outboundName string, state BalancerGroupState, selectedLink string) {
		if outboundName == "proxy" && state.SelectedTag == "『jp-02』" {
			gotLink <- selectedLink
		}
	}
	t.Cleanup(func() {
		OnObservatoryUpdateHook = prevHook
		OnObservatoryHookNeeded = prevNeeded
		OnBalancerStateUpdateHook = prevBalancer
	})

	stop := observatoryProducer(listener.Addr().(*net.TCPAddr).Port, []string{"proxy"}, 10*time.Second, false)
	t.Cleanup(stop)

	select {
	case link := <-gotLink:
		if link != "socks5://127.0.0.1:1080#jp-02" {
			t.Fatalf("persisted link = %q, want socks5://127.0.0.1:1080#jp-02", link)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected background sticky balancer state persistence with 0 WS subscribers")
	}
	// Lightweight idle sticky polling must not invoke GetOutboundStatus unnecessarily.
	if got := observer.calls.Load(); got != 0 {
		t.Fatalf("expected 0 GetOutboundStatus calls in idle sticky-only background mode, got %d", got)
	}
}

