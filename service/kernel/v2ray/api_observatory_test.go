package v2ray

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/app/observatory"
	pb "github.com/v2fly/v2ray-core/v5/app/observatory/command"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type observatoryTestServer struct {
	pb.UnimplementedObservatoryServiceServer
	calls       atomic.Int32
	unavailable atomic.Bool
}

func (s *observatoryTestServer) GetOutboundStatus(context.Context, *pb.GetOutboundStatusRequest) (*pb.GetOutboundStatusResponse, error) {
	s.calls.Add(1)
	if s.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "restarting")
	}
	return &pb.GetOutboundStatusResponse{Status: &observatory.ObservationResult{Status: []*observatory.OutboundStatus{{OutboundTag: "unknown", Alive: true}}}}, nil
}

type connectionEvents struct{ ended chan struct{} }

func (s *connectionEvents) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}
func (s *connectionEvents) HandleRPC(context.Context, stats.RPCStats) {}
func (s *connectionEvents) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}
func (s *connectionEvents) HandleConn(_ context.Context, event stats.ConnStats) {
	if _, ok := event.(*stats.ConnEnd); ok {
		select {
		case s.ended <- struct{}{}:
		default:
		}
	}
}

func TestObservatoryUnknownTag(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	events := &connectionEvents{ended: make(chan struct{}, 1)}
	server := grpc.NewServer(grpc.StatsHandler(events))
	observer := &observatoryTestServer{}
	pb.RegisterObservatoryServiceServer(server, observer)
	go server.Serve(listener)
	defer server.Stop()
	if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: 1}); err != nil {
		t.Fatal(err)
	}
	defer configure.ClearConnects("proxy")
	ProcessManager.mu.Lock()
	previous := ProcessManager.p
	ProcessManager.p = &Process{tag2WhichIndex: map[string]int{}}
	ProcessManager.mu.Unlock()
	defer func() { ProcessManager.mu.Lock(); ProcessManager.p = previous; ProcessManager.mu.Unlock() }()
	box := ApiFeed.SubscribeMessage("observatory")
	defer box.Cancel()
	stop := ObservatoryProducer(listener.Addr().(*net.TCPAddr).Port, []string{"proxy"})
	defer stop()
	select {
	case msg := <-box.Messages:
		statuses := msg.Body.(gin.H)["outboundStatus"].([]OutboundStatus)
		for _, s := range statuses {
			if s.Which != nil {
				t.Errorf("unknown tag attributed to %+v", s.Which)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no observatory response")
	}
	// Removing the connected list makes index zero out of bounds as well.
	if err := configure.ClearConnects("proxy"); err != nil {
		t.Fatal(err)
	}
	before := observer.calls.Load()
	time.Sleep(1500 * time.Millisecond)
	if calls := observer.calls.Load() - before; calls > 2 {
		t.Errorf("polled %d times in 1.5 seconds", calls)
	}
	observer.unavailable.Store(true)
	select {
	case <-events.ended:
	case <-time.After(3 * time.Second):
		t.Error("unavailable connection was not closed before reconnecting")
	}
}

type burstObservatoryTestServer struct {
	pb.UnimplementedObservatoryServiceServer
	byTag map[string][]*observatory.OutboundStatus
}

func (s *burstObservatoryTestServer) GetOutboundStatus(_ context.Context, req *pb.GetOutboundStatusRequest) (*pb.GetOutboundStatusResponse, error) {
	return &pb.GetOutboundStatusResponse{
		Status: &observatory.ObservationResult{
			Status: s.byTag[req.GetTag()],
		},
	}, nil
}

func TestObservatoryBurstHealthPingAndPinnedGroupRefAttribution(t *testing.T) {
	setupActiveOutboundTest(t, []string{"pinned", "jp"}, "jp")

	// Seed 4 standalone servers: 2 in "pinned" (first one pinned via Selected,
	// so applySelection drops server #2 from serverInfos) and 2 in "jp".
	for i := 1; i <= 4; i++ {
		obj := &serverObj.SOCKS{
			Name:     "srv-" + string(rune('0'+i)),
			Server:   "192.0.2." + string(rune('0'+i)),
			Port:     1080,
			Protocol: "socks5",
		}
		if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
			t.Fatal(err)
		}
	}
	sr1, err := configure.NewLocator().Locate(&configure.NodeRef{TYPE: configure.ServerType, ID: 1})
	if err != nil {
		t.Fatal(err)
	}
	setting := configure.GetOutboundSetting("pinned")
	setting.Selected = sr1.ServerObj.ExportToURL()
	if err := configure.SetOutboundSetting("pinned", setting); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []configure.NodeRef{
		{TYPE: configure.ServerType, ID: 1, Outbound: "pinned"},
		{TYPE: configure.ServerType, ID: 2, Outbound: "pinned"},
		{TYPE: configure.ServerType, ID: 3, Outbound: "jp"},
		{TYPE: configure.ServerType, ID: 4, Outbound: "jp"},
	} {
		if err := configure.AddConnect(ref); err != nil {
			t.Fatal(err)
		}
	}

	cfg := configure.NewSetting()
	cfg.DnsMode = configure.DnsModeOff
	tmpl, err := NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatalf("NewTemplateFromConnectedServers: %v", err)
	}
	defer tmpl.Close()

	// "pinned" was collapsed to 1 active outbound so only "jp" has an observer.
	if tmpl.HasObservedGroup("pinned") {
		t.Fatalf("pinned group should not have an observer")
	}
	if !tmpl.HasObservedGroup("jp") {
		t.Fatalf("jp group should have an observer")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterObservatoryServiceServer(server, &burstObservatoryTestServer{
		byTag: map[string][]*observatory.OutboundStatus{
			"jp": {
				{
					OutboundTag: GroupWrapper("srv-3"),
					Alive:       false,
					LastTryTime: 0, // xray-core burst observer always leaves LastTryTime == 0
					HealthPing:  &observatory.HealthPingMeasurementResult{All: 3, Fail: 3},
				},
				{
					OutboundTag: GroupWrapper("srv-4"),
					Alive:       false,
					LastTryTime: 0,
					HealthPing:  &observatory.HealthPingMeasurementResult{All: 0, Fail: 0},
				},
			},
		},
	})
	go server.Serve(listener)
	defer server.Stop()

	proc := &Process{}
	proc.initObservedRefs(tmpl)
	ProcessManager.mu.Lock()
	previous := ProcessManager.p
	ProcessManager.p = proc
	ProcessManager.mu.Unlock()
	defer func() {
		ProcessManager.mu.Lock()
		ProcessManager.p = previous
		ProcessManager.mu.Unlock()
	}()

	gotHook := make(chan []OutboundStatus, 1)
	prevHook := OnObservatoryUpdateHook
	OnObservatoryUpdateHook = func(outboundName string, statuses []OutboundStatus) {
		if outboundName == "jp" {
			select {
			case gotHook <- statuses:
			default:
			}
		}
	}
	defer func() { OnObservatoryUpdateHook = prevHook }()

	stop := ObservatoryProducer(listener.Addr().(*net.TCPAddr).Port, []string{"jp"})
	defer stop()

	select {
	case statuses := <-gotHook:
		if len(statuses) != 2 {
			t.Fatalf("expected 2 statuses, got %+v", statuses)
		}
		byID := make(map[int]OutboundStatus, len(statuses))
		for _, st := range statuses {
			if st.Which == nil {
				t.Fatalf("nil Which in status %+v", st)
			}
			if st.Which.Outbound != "jp" {
				t.Fatalf("status outbound = %q, want jp (%+v)", st.Which.Outbound, st)
			}
			byID[st.Which.ID] = st
		}
		s3, ok := byID[3]
		if !ok {
			t.Fatalf("srv-3 (ID=3) misattributed; got IDs %+v", byID)
		}
		if s3.LastTryTime != 0 || s3.ProbeAll != 3 || s3.ProbeFail != 3 || !s3.IsProbedDead() {
			t.Fatalf("srv-3 status = %+v, want IsProbedDead()=true via HealthPing(3/3)", s3)
		}
		s4, ok := byID[4]
		if !ok {
			t.Fatalf("srv-4 (ID=4) misattributed; got IDs %+v", byID)
		}
		if s4.IsProbedDead() {
			t.Fatalf("srv-4 with HealthPing(0/0) and LastTryTime=0 must not be IsProbedDead(): %+v", s4)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ObservatoryProducer hook")
	}
}

type fakeBalancerStateServer struct {
	mu     sync.Mutex
	states map[string]BalancerGroupState
}

func (s *fakeBalancerStateServer) register(srv *grpc.Server) {
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: balancerStateServiceName,
		HandlerType: (*interface{})(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "GetBalancerStates",
				Handler: func(_ interface{}, ctx context.Context, dec func(interface{}) error, _ grpc.UnaryServerInterceptor) (interface{}, error) {
					var req wrapperspb.BytesValue
					if err := dec(&req); err != nil {
						return nil, err
					}
					var parsed struct {
						Tags []string `json:"tags"`
					}
					_ = json.Unmarshal(req.GetValue(), &parsed)
					s.mu.Lock()
					out := make([]BalancerGroupState, 0, len(parsed.Tags))
					for _, tag := range parsed.Tags {
						if st, ok := s.states[tag]; ok {
							out = append(out, st)
						}
					}
					s.mu.Unlock()
					payload, _ := json.Marshal(struct {
						States []BalancerGroupState `json:"states"`
					}{States: out})
					return wrapperspb.Bytes(payload), nil
				},
			},
		},
	}, struct{}{})
}

func TestObservatoryBalancerStateAndHook(t *testing.T) {
	setupActiveOutboundTest(t, []string{"jp"}, "jp")

	baseID := configure.GetLenServers()
	for i := 1; i <= 2; i++ {
		obj := &serverObj.SOCKS{
			Name:     "jp-" + string(rune('0'+i)),
			Server:   "198.51.100." + string(rune('0'+i)),
			Port:     1080,
			Protocol: "socks5",
		}
		if err := configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}}); err != nil {
			t.Fatal(err)
		}
	}
	id1 := baseID + 1
	id2 := baseID + 2
	setting := configure.GetOutboundSetting("jp")
	setting.Type = configure.StickyLeastPing
	if err := configure.SetOutboundSetting("jp", setting); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{id1, id2} {
		if err := configure.AddConnect(configure.NodeRef{TYPE: configure.ServerType, ID: id, Outbound: "jp"}); err != nil {
			t.Fatal(err)
		}
	}

	cfg := configure.NewSetting()
	cfg.DnsMode = configure.DnsModeOff
	tmpl, err := NewTemplateFromConnectedServers(cfg)
	if err != nil {
		t.Fatalf("NewTemplateFromConnectedServers: %v", err)
	}
	defer tmpl.Close()

	tag1 := GroupWrapper("jp-1")
	tag2 := GroupWrapper("jp-2")
	stateSrv := &fakeBalancerStateServer{
		states: map[string]BalancerGroupState{
			"jp": {
				Tag:         "jp",
				Strategy:    string(configure.StickyLeastPing),
				SelectedTag: tag2,
				PrimaryTag:  tag2,
				StickySince: 1700000000,
			},
		},
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterObservatoryServiceServer(server, &burstObservatoryTestServer{
		byTag: map[string][]*observatory.OutboundStatus{
			"jp": {
				{OutboundTag: tag1, Alive: true, Delay: 50},
				{OutboundTag: tag2, Alive: true, Delay: 95},
			},
		},
	})
	stateSrv.register(server)
	go server.Serve(listener)
	defer server.Stop()

	proc := &Process{template: tmpl}
	proc.initObservedRefs(tmpl)
	ProcessManager.mu.Lock()
	previous := ProcessManager.p
	ProcessManager.p = proc
	ProcessManager.mu.Unlock()
	defer func() {
		ProcessManager.mu.Lock()
		ProcessManager.p = previous
		ProcessManager.mu.Unlock()
	}()

	type hookEvent struct {
		group string
		state BalancerGroupState
		link  string
	}
	hookCh := make(chan hookEvent, 8)
	prevHook := OnBalancerStateUpdateHook
	OnBalancerStateUpdateHook = func(outboundName string, state BalancerGroupState, selectedLink string) {
		hookCh <- hookEvent{group: outboundName, state: state, link: selectedLink}
	}
	defer func() { OnBalancerStateUpdateHook = prevHook }()

	box := ApiFeed.SubscribeMessage("observatory")
	defer box.Cancel()

	stop := ObservatoryProducer(listener.Addr().(*net.TCPAddr).Port, []string{"jp"})
	defer stop()

	// First tick: jp-2 is reported even though jp-1 has lower latency.
	select {
	case msg := <-box.Messages:
		body := msg.Body.(gin.H)
		sel, ok := body["selectedWhich"].(*configure.Which)
		if !ok || sel == nil || sel.ID != id2 || sel.Outbound != "jp" {
			t.Fatalf("selectedWhich = %#v, want ID=%d Outbound=jp", body["selectedWhich"], id2)
		}
		bs, ok := body["balancerState"].(BalancerStatePayload)
		if !ok || bs.Strategy != string(configure.StickyLeastPing) || bs.SelectedTag != tag2 || bs.PrimaryWhich == nil || bs.PrimaryWhich.ID != id2 {
			t.Fatalf("balancerState = %#v", body["balancerState"])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for observatory message")
	}

	if got := ProcessManager.SelectedTag("jp"); got != tag2 {
		t.Fatalf("ProcessManager.SelectedTag(jp) = %q, want %q", got, tag2)
	}

	// Hook must fire once for initial selection with matching share link.
	select {
	case ev := <-hookCh:
		if ev.group != "jp" || ev.state.SelectedTag != tag2 || ev.link != tmpl.Tag2Link[tag2] {
			t.Fatalf("unexpected first hook event: %+v (want link %q)", ev, tmpl.Tag2Link[tag2])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial OnBalancerStateUpdateHook")
	}

	// Wait through another poll tick with unchanged state; neither a duplicate
	// observatory WS broadcast nor a duplicate balancer hook should fire.
	select {
	case dup := <-box.Messages:
		t.Fatalf("expected unchanged observatory tick to suppress duplicate broadcast, got %+v", dup)
	case ev := <-hookCh:
		t.Fatalf("hook should not fire when selectedTag is unchanged, got %+v", ev)
	case <-time.After(ApiFeedInterval + 300*time.Millisecond):
	}

	// A newly attached subscriber must still receive the current snapshot on the next tick.
	box2 := ApiFeed.SubscribeMessage("observatory")
	defer box2.Cancel()
	select {
	case msg := <-box2.Messages:
		body := msg.Body.(gin.H)
		if sel, _ := body["selectedWhich"].(*configure.Which); sel == nil || sel.ID != id2 {
			t.Fatalf("new subscriber selectedWhich = %#v, want ID=%d", body["selectedWhich"], id2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new subscriber did not receive initial observatory snapshot")
	}

	// Flip selectedTag to jp-1 and confirm hook fires once with the new link.
	stateSrv.mu.Lock()
	stateSrv.states["jp"] = BalancerGroupState{
		Tag:            "jp",
		Strategy:       string(configure.StickyLeastPing),
		SelectedTag:    tag1,
		PrimaryTag:     tag2,
		FailoverActive: true,
		StickySince:    1700000100,
	}
	stateSrv.mu.Unlock()

	select {
	case ev := <-hookCh:
		if ev.state.SelectedTag != tag1 || !ev.state.FailoverActive || ev.link != tmpl.Tag2Link[tag1] {
			t.Fatalf("unexpected second hook event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for switched OnBalancerStateUpdateHook")
	}
	if got := ProcessManager.SelectedTag("jp"); got != tag1 {
		t.Fatalf("ProcessManager.SelectedTag(jp) after switch = %q, want %q", got, tag1)
	}
}

