package v2ray

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	pb "github.com/v2fly/v2ray-core/v5/app/observatory/command"
	statscommand "github.com/v2fly/v2ray-core/v5/app/stats/command"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const balancerStateServiceName = "v2raya.core.app.observatory.BalancerStateService"

var (
	ApiProducts = []string{
		"observatory",
		"running_state",
		"traffic",
		"catalog_changed",
	}
	ApiFeed *Feed
)

// OnObservatoryUpdateHook receives outbound health snapshots published by
// ObservatoryProducer so server/service can self-heal rotated skip-cert-verify pins.
var OnObservatoryUpdateHook func(outboundName string, statuses []OutboundStatus)

// OnObservatoryHookNeeded optionally narrows when OnObservatoryUpdateHook
// requires background gRPC polling while no WebSocket client is subscribed.
// When nil, any non-nil OnObservatoryUpdateHook polls at the producer's
// background interval.
var OnObservatoryHookNeeded func(p *Process) bool

// BalancerGroupState mirrors core/hint/app/observatory/multiobservatory.BalancerGroupState.
type BalancerGroupState struct {
	Tag            string `json:"tag"`
	Strategy       string `json:"strategy,omitempty"`
	SelectedTag    string `json:"selectedTag,omitempty"`
	PrimaryTag     string `json:"primaryTag,omitempty"`
	FailoverActive bool   `json:"failoverActive,omitempty"`
	StickySince    int64  `json:"stickySince,omitempty"`
}

// BalancerStatePayload is the optional live balancer selection summary emitted
// alongside outboundStatus in WebSocket "observatory" frames.
type BalancerStatePayload struct {
	Strategy       string           `json:"strategy,omitempty"`
	SelectedTag    string           `json:"selectedTag,omitempty"`
	PrimaryWhich   *configure.Which `json:"primaryWhich,omitempty"`
	FailoverActive bool             `json:"failoverActive,omitempty"`
	StickySince    int64            `json:"stickySince,omitempty"`
}

// OnBalancerStateUpdateHook is called whenever a group's live core-selected
// outbound tag changes, so server/service can persist sticky node hints and
// invalidate cached egress probes without writing every poll tick.
var OnBalancerStateUpdateHook func(outboundName string, state BalancerGroupState, selectedLink string)

const (
	ApiFeedBoxSize                  = 10
	ApiFeedInterval                 = 1 * time.Second
	observatoryBackgroundIntervalMax = 10 * time.Second
)

type OutboundStatus struct {
	Alive bool  `json:"alive"`
	Delay int64 `json:"delay"`
	//LastErrorReason string           `json:"last_error_reason"`
	OutboundTag  string           `json:"outbound_tag"`
	Which        *configure.Which `json:"which"`
	LastSeenTime int64            `json:"last_seen_time"`
	LastTryTime  int64            `json:"last_try_time"`
	// ProbeAll and ProbeFail carry xray-core burst observer's HealthPing sample
	// counts (burst leaves LastTryTime == 0). Omitted from JSON so WebSocket
	// frames remain unchanged for frontend diffing.
	ProbeAll  int64 `json:"-"`
	ProbeFail int64 `json:"-"`
}

// IsProbedDead reports whether the observatory has completed at least one
// failed health probe for this outbound. Legacy v2ray-core reports LastTryTime,
// whereas v2raya_core's burst observer leaves LastTryTime == 0 and reports
// probe counts in HealthPing (All/Fail).
func (s OutboundStatus) IsProbedDead() bool {
	if s.Alive {
		return false
	}
	return s.LastTryTime > 0 || s.ProbeFail > 0
}

func init() {
	ApiFeed = NewSubscriptions(ApiFeedBoxSize)
	for _, product := range ApiProducts {
		ApiFeed.RegisterProduct(product)
	}
}

type ObservatoryResp struct {
	OutboundName string
	Resp         *pb.GetOutboundStatusResponse
}

func getObservatoryResponses(conn *grpc.ClientConn, observatoryTags []string) (r []ObservatoryResp, err error) {
	c := pb.NewObservatoryServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if len(observatoryTags) == 0 {
		observatoryTags = append(observatoryTags, "")
	}
	for _, tag := range observatoryTags {
		resp, err := c.GetOutboundStatus(ctx, &pb.GetOutboundStatusRequest{
			Tag: tag,
		})
		if err != nil {
			return nil, err
		}
		r = append(r, ObservatoryResp{OutboundName: tag, Resp: resp})
	}
	return r, nil
}

func observatoryBackgroundInterval(minProbeInterval time.Duration) time.Duration {
	if minProbeInterval <= 0 {
		return observatoryBackgroundIntervalMax
	}
	interval := minProbeInterval / 2
	if interval < ApiFeedInterval {
		return ApiFeedInterval
	}
	if interval > observatoryBackgroundIntervalMax {
		return observatoryBackgroundIntervalMax
	}
	return interval
}

func getBalancerStates(ctx context.Context, conn *grpc.ClientConn, tags []string) (map[string]BalancerGroupState, error) {
	if conn == nil || len(tags) == 0 {
		return nil, nil
	}
	reqBytes, err := json.Marshal(struct {
		Tags []string `json:"tags"`
	}{Tags: tags})
	if err != nil {
		return nil, nil
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var resp wrapperspb.BytesValue
	if err := conn.Invoke(callCtx, "/"+balancerStateServiceName+"/GetBalancerStates", wrapperspb.Bytes(reqBytes), &resp); err != nil {
		return nil, err
	}
	var parsed struct {
		States []BalancerGroupState `json:"states"`
	}
	if err := json.Unmarshal(resp.GetValue(), &parsed); err != nil {
		return nil, nil
	}
	out := make(map[string]BalancerGroupState, len(parsed.States))
	for _, st := range parsed.States {
		if st.Tag != "" {
			out[st.Tag] = st
		}
	}
	return out, nil
}

func processHasStickyGroup(p *Process) bool {
	if p == nil || p.template == nil {
		return false
	}
	for _, strategy := range p.template.GroupStrategies {
		if configure.ObservatoryType(strategy).IsSticky() {
			return true
		}
	}
	return false
}

// ObservatoryProducer monitors outbound status through the core's v2ray-compatible
// observatory gRPC service and publishes to ApiFeed.
func ObservatoryProducer(apiPort int, observatoryTags []string) (closeFunc func()) {
	return observatoryProducer(apiPort, observatoryTags, ApiFeedInterval, true)
}

func hashObservatoryFrame(
	outboundName string,
	statuses []OutboundStatus,
	hasState bool,
	st BalancerGroupState,
	selectedWhich *configure.Which,
	primaryWhich *configure.Which,
) uint64 {
	h := fnv.New64a()
	var buf [8]byte
	writeU64 := func(v uint64) {
		binary.LittleEndian.PutUint64(buf[:], v)
		_, _ = h.Write(buf[:])
	}
	writeStr := func(s string) {
		writeU64(uint64(len(s)))
		_, _ = h.Write([]byte(s))
	}
	writeWhich := func(w *configure.Which) {
		if w == nil {
			writeU64(0)
			return
		}
		writeU64(1)
		writeStr(string(w.TYPE))
		writeU64(uint64(w.ID))
		writeU64(uint64(w.Sub))
		writeStr(w.Outbound)
	}

	writeStr(outboundName)
	writeU64(uint64(len(statuses)))
	for i := range statuses {
		s := &statuses[i]
		if s.Alive {
			writeU64(1)
		} else {
			writeU64(0)
		}
		writeU64(uint64(s.Delay))
		writeStr(s.OutboundTag)
		writeWhich(s.Which)
		writeU64(uint64(s.LastSeenTime))
		writeU64(uint64(s.LastTryTime))
	}
	if hasState {
		writeU64(1)
		writeStr(st.Strategy)
		writeStr(st.SelectedTag)
		writeWhich(selectedWhich)
		writeWhich(primaryWhich)
		if st.FailoverActive {
			writeU64(1)
		} else {
			writeU64(0)
		}
		writeU64(uint64(st.StickySince))
	} else {
		writeU64(0)
	}
	return h.Sum64()
}

func observatoryProducer(apiPort int, observatoryTags []string, bgInterval time.Duration, hasAutoPinCandidates bool) (closeFunc func()) {
	if bgInterval < ApiFeedInterval {
		bgInterval = ApiFeedInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	var closeOnce sync.Once
	go func() {
		const product = "observatory"
		var cachedProc *Process
		var cachedRefs []*configure.NodeRef
		lastPublishedDigest := make(map[string]uint64, len(observatoryTags))
		var lastPublishedEpoch uint64

		sleepOrWake := func(d time.Duration, wakeOnSub bool) bool {
			timer := time.NewTimer(d)
			defer timer.Stop()
			if wakeOnSub {
				select {
				case <-ctx.Done():
					return false
				case <-ApiFeed.SubscriberWakeCh(product):
					return true
				case <-timer.C:
					return true
				}
			}
			select {
			case <-ctx.Done():
				return false
			case <-timer.C:
				return true
			}
		}

		notifyBalancerState := func(p *Process, outboundName string, st BalancerGroupState) {
			if st.Strategy == "" && p.template != nil {
				st.Strategy = p.template.GroupStrategies[outboundName]
			}
			if p.setSelectedTag(outboundName, st.SelectedTag) {
				if balancerHook := OnBalancerStateUpdateHook; balancerHook != nil {
					var selectedLink string
					if p.template != nil && st.SelectedTag != "" {
						selectedLink = p.template.Tag2Link[st.SelectedTag]
					}
					balancerHook(outboundName, st, selectedLink)
				}
			}
		}

		for {
			hasSub := ApiFeed.SubscriberCount(product) > 0
			hook := OnObservatoryUpdateHook
			p := ProcessManager.Process()
			needHook := hook != nil
			if needHook && OnObservatoryHookNeeded != nil {
				if p != nil {
					needHook = OnObservatoryHookNeeded(p)
				} else {
					needHook = hasAutoPinCandidates
				}
			}
			needBalancerHook := OnBalancerStateUpdateHook != nil && processHasStickyGroup(p)

			if !hasSub && !needHook && !needBalancerHook {
				if !ApiFeed.WaitForSubscriber(ctx, product) {
					return
				}
				continue
			}

			waitDur := ApiFeedInterval
			if !hasSub {
				waitDur = bgInterval
			}

			if p == nil {
				if !sleepOrWake(ApiFeedInterval, !hasSub) {
					return
				}
				continue
			}

			conn, err := defaultCoreAPIPool.get(apiPort)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Warn("ObservatoryProducer: did not connect: %v", err)
				if !sleepOrWake(waitDur, !hasSub) {
					return
				}
				continue
			}

			// When idle without WebSocket subscribers or auto-pin hooks, only poll
			// lightweight BalancerStateService so sticky selections still persist.
			if !hasSub && !needHook && needBalancerHook {
				statesByTag, err := getBalancerStates(ctx, conn, observatoryTags)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					if status.Code(err) == codes.Unavailable {
						defaultCoreAPIPool.reset(apiPort, conn)
					}
				} else {
					for _, tag := range observatoryTags {
						if st, ok := statesByTag[tag]; ok {
							notifyBalancerState(p, tag, st)
						}
					}
				}
				if !sleepOrWake(waitDur, true) {
					return
				}
				continue
			}

			resps, err := getObservatoryResponses(conn, observatoryTags)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if status.Code(err) == codes.Unavailable {
					defaultCoreAPIPool.reset(apiPort, conn)
					if !sleepOrWake(waitDur, !hasSub) {
						return
					}
					continue
				}
				log.Warn("ObservatoryProducer: %v", err)
			} else {
				if p != cachedProc {
					cachedProc = p
					clear(lastPublishedDigest)
					lastPublishedEpoch = 0
					if len(p.outboundTag2Ref) == 0 && len(p.tag2Ref) == 0 {
						cachedRefs = configure.GetConnectedServers().Get()
					} else {
						cachedRefs = nil
					}
				}
				publishSub := ApiFeed.SubscriberCount(product) > 0
				subEpoch := ApiFeed.SubscriberEpoch(product)
				forcePublish := subEpoch != lastPublishedEpoch
				var statesByTag map[string]BalancerGroupState
				if publishSub || needBalancerHook {
					statesByTag, _ = getBalancerStates(ctx, conn, observatoryTags)
				}
				for _, r := range resps {
					outboundStatus := r.Resp.GetStatus().GetStatus()
					os := make([]OutboundStatus, 0, len(outboundStatus))
					for _, observed := range outboundStatus {
						ref, ok := p.resolveObservedRef(r.OutboundName, observed.OutboundTag, cachedRefs)
						if !ok {
							continue
						}
						var probeAll, probeFail int64
						if hp := observed.GetHealthPing(); hp != nil {
							probeAll = hp.GetAll()
							probeFail = hp.GetFail()
						}
						os = append(os, OutboundStatus{
							Alive:        observed.Alive,
							Delay:        observed.Delay,
							OutboundTag:  observed.OutboundTag,
							Which:        &configure.Which{NodeRef: ref},
							LastSeenTime: observed.LastSeenTime,
							LastTryTime:  observed.LastTryTime,
							ProbeAll:     probeAll,
							ProbeFail:    probeFail,
						})
					}
					st, hasState := statesByTag[r.OutboundName]
					if hasState {
						if st.Strategy == "" && p.template != nil {
							st.Strategy = p.template.GroupStrategies[r.OutboundName]
						}
						notifyBalancerState(p, r.OutboundName, st)
					}
					if publishSub {
						var selectedWhich *configure.Which
						var primaryWhich *configure.Which
						if hasState {
							if st.SelectedTag != "" {
								if ref, resolved := p.resolveObservedRef(r.OutboundName, st.SelectedTag, cachedRefs); resolved {
									selectedWhich = &configure.Which{NodeRef: ref}
								}
							}
							if st.PrimaryTag != "" {
								if ref, resolved := p.resolveObservedRef(r.OutboundName, st.PrimaryTag, cachedRefs); resolved {
									primaryWhich = &configure.Which{NodeRef: ref}
								}
							}
						}
						digest := hashObservatoryFrame(r.OutboundName, os, hasState, st, selectedWhich, primaryWhich)
						prevDigest, hasPrev := lastPublishedDigest[r.OutboundName]
						if forcePublish || !hasPrev || digest != prevDigest {
							msg := gin.H{
								"outboundName":   r.OutboundName,
								"outboundStatus": os,
							}
							if hasState {
								msg["selectedWhich"] = selectedWhich
								msg["balancerState"] = BalancerStatePayload{
									Strategy:       st.Strategy,
									SelectedTag:    st.SelectedTag,
									PrimaryWhich:   primaryWhich,
									FailoverActive: st.FailoverActive,
									StickySince:    st.StickySince,
								}
							}
							ApiFeed.ProductMessage(product, msg)
							lastPublishedDigest[r.OutboundName] = digest
						}
					}
					if hook != nil && needHook {
						hook(r.OutboundName, os)
					}
				}
				if publishSub {
					lastPublishedEpoch = subEpoch
				}
			}

			if !sleepOrWake(waitDur, !hasSub) {
				return
			}
		}
	}()
	return func() {
		closeOnce.Do(cancel)
	}
}

type trafficSample struct {
	Up        float64 `json:"up"`
	Down      float64 `json:"down"`
	UpTotal   int64   `json:"upTotal"`
	DownTotal int64   `json:"downTotal"`
}

type trafficCounter struct {
	up, down int64
	at       time.Time
}

func (c *trafficCounter) sample(stats []*statscommand.Stat, now time.Time) trafficSample {
	var sample trafficSample
	for _, stat := range stats {
		name := stat.GetName()
		if !strings.HasPrefix(name, "outbound>>>") {
			continue
		}
		tag, direction, ok := strings.Cut(strings.TrimPrefix(name, "outbound>>>"), ">>>traffic>>>")
		if !ok {
			continue
		}
		switch tag {
		case "direct", "block", "dns-out", "api-out":
			continue
		}
		switch direction {
		case "uplink":
			sample.UpTotal += stat.GetValue()
		case "downlink":
			sample.DownTotal += stat.GetValue()
		}
	}
	if elapsed := now.Sub(c.at).Seconds(); !c.at.IsZero() && elapsed > 0 {
		// A restarted core can reset counters between successful samples.
		if sample.UpTotal >= c.up {
			sample.Up = float64(sample.UpTotal-c.up) / elapsed
		}
		if sample.DownTotal >= c.down {
			sample.Down = float64(sample.DownTotal-c.down) / elapsed
		}
	}
	c.up, c.down, c.at = sample.UpTotal, sample.DownTotal, now
	return sample
}

// TrafficProducer publishes outbound byte totals and rates while at least one
// subscriber is listening on ApiFeed("traffic"), sleeping with zero gRPC polls
// when idle.
func TrafficProducer(apiPort int) (closeFunc func()) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		const product = "traffic"
		var counter trafficCounter
		for {
			if ApiFeed.SubscriberCount(product) == 0 {
				counter = trafficCounter{}
				if !ApiFeed.WaitForSubscriber(ctx, product) {
					return
				}
			}
			conn, err := defaultCoreAPIPool.get(apiPort)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Warn("TrafficProducer: did not connect: %v", err)
				timer := time.NewTimer(ApiFeedInterval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			queryCtx, queryCancel := context.WithTimeout(ctx, ApiFeedInterval)
			var response statscommand.QueryStatsResponse
			// The merged core registers xray's service; the v2fly messages share its wire format.
			err = conn.Invoke(queryCtx, "/xray.app.stats.command.StatsService/QueryStats",
				&statscommand.QueryStatsRequest{Pattern: "outbound>>>", Reset_: false}, &response)
			queryCancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				if status.Code(err) == codes.Unavailable {
					defaultCoreAPIPool.reset(apiPort, conn)
				}
				log.Warn("TrafficProducer: %v", err)
			} else {
				ApiFeed.ProductMessage(product, counter.sample(response.GetStat(), time.Now()))
			}
			timer := time.NewTimer(ApiFeedInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return cancel
}
