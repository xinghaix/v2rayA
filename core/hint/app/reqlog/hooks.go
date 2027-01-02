// SPDX-License-Identifier: MPL-2.0

package reqlog

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xray_dispatcher "github.com/xtls/xray-core/app/dispatcher"
	xray_proxyman "github.com/xtls/xray-core/app/proxyman"
	xray_router "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/proto"
)

type traceCtxKey struct{}

type traceContext struct {
	tracker   *Tracker
	content   *session.Content
	startedAt time.Time
	forcedTag string

	started atomic.Bool
	id      atomic.Uint64

	mu       sync.Mutex
	ruleTag  string
	routeTag string
	errMsg   string
	cleanup  func() bool
}

func (tc *traceContext) releaseContent() {
	tc.mu.Lock()
	stop := tc.cleanup
	tc.cleanup = nil
	tc.mu.Unlock()
	if stop != nil {
		stop()
	}
	tc.tracker.unregisterContentTrace(tc.content)
}

func (tc *traceContext) SubmitError(err error) {
	if err == nil {
		return
	}
	tc.mu.Lock()
	if tc.errMsg == "" {
		tc.errMsg = err.Error()
	}
	tc.mu.Unlock()
}

func (tc *traceContext) setRoute(ruleTag, outTag string) {
	tc.mu.Lock()
	tc.ruleTag = ruleTag
	tc.routeTag = outTag
	tc.mu.Unlock()
}

func (tc *traceContext) snapshotMeta() (ruleTag, routeTag, errMsg string) {
	tc.mu.Lock()
	ruleTag, routeTag, errMsg = tc.ruleTag, tc.routeTag, tc.errMsg
	tc.mu.Unlock()
	return
}

func withTrace(ctx context.Context, tc *traceContext) context.Context {
	return context.WithValue(ctx, traceCtxKey{}, tc)
}

func traceFromContext(ctx context.Context) *traceContext {
	if v, ok := ctx.Value(traceCtxKey{}).(*traceContext); ok {
		return v
	}
	return nil
}

// ---------- Wrapped Dispatcher ----------

type wrappedDispatcher struct {
	inner   routing.Dispatcher
	tracker *Tracker
}

func (d *wrappedDispatcher) Type() interface{} { return routing.DispatcherType() }
func (d *wrappedDispatcher) Start() error      { return d.inner.Start() }
func (d *wrappedDispatcher) Close() error      { return d.inner.Close() }

func (d *wrappedDispatcher) prepareContext(ctx context.Context) (context.Context, *traceContext) {
	if !d.tracker.Enabled() {
		return ctx, nil
	}
	// Already inside a tracked parent request (e.g. proxySettings tagged hop).
	if traceFromContext(ctx) != nil {
		return ctx, nil
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.Tag == "" || inbound.Tag == "api-in" {
		return ctx, nil
	}
	content := session.ContentFromContext(ctx)
	if content != nil && content.SkipDNSResolve && content.Protocol == "dns" {
		// DNS queries are already captured with full DNS chains via core/dns observer.
		return ctx, nil
	}
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	tc := &traceContext{
		tracker:   d.tracker,
		content:   content,
		startedAt: time.Now(),
		forcedTag: session.GetForcedOutboundTagFromContext(ctx),
	}
	d.tracker.registerContentTrace(content, tc)
	tc.cleanup = context.AfterFunc(ctx, func() {
		d.tracker.unregisterContentTrace(content)
	})
	ctx = withTrace(ctx, tc)
	ctx = session.TrackedConnectionError(ctx, tc)
	return ctx, tc
}

func (d *wrappedDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	ctx, tc := d.prepareContext(ctx)
	link, err := d.inner.Dispatch(ctx, dest)
	if err != nil && tc != nil {
		tc.releaseContent()
	}
	return link, err
}

func (d *wrappedDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	ctx, tc := d.prepareContext(ctx)
	if tc != nil {
		defer tc.releaseContent()
	}
	return d.inner.DispatchLink(ctx, dest, link)
}

// ---------- Wrapped Router ----------

type wrappedRouter struct {
	inner   routing.Router
	tracker *Tracker
}

func (r *wrappedRouter) Type() interface{} { return routing.RouterType() }
func (r *wrappedRouter) Start() error      { return r.inner.Start() }
func (r *wrappedRouter) Close() error      { return r.inner.Close() }
func (r *wrappedRouter) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	return r.inner.AddRule(config, shouldAppend)
}
func (r *wrappedRouter) RemoveRule(tag string) error { return r.inner.RemoveRule(tag) }
func (r *wrappedRouter) ListRule() []routing.Route   { return r.inner.ListRule() }

func (r *wrappedRouter) PickRoute(rctx routing.Context) (routing.Route, error) {
	route, err := r.inner.PickRoute(rctx)
	if err == nil && route != nil && r.tracker.Enabled() {
		if rc, ok := rctx.(*routing_session.Context); ok && rc.Content != nil {
			if tc := r.tracker.lookupContentTrace(rc.Content); tc != nil {
				tc.setRoute(route.GetRuleTag(), route.GetOutboundTag())
			}
		}
	}
	return route, err
}

func (r *wrappedRouter) GetPrincipleTarget(tag string) ([]string, error) {
	if b, ok := r.inner.(routing.BalancerPrincipleTarget); ok {
		return b.GetPrincipleTarget(tag)
	}
	return nil, common.ErrNoClue
}

func (r *wrappedRouter) SetOverrideTarget(tag, target string) error {
	if b, ok := r.inner.(routing.BalancerOverrider); ok {
		return b.SetOverrideTarget(tag, target)
	}
	return common.ErrNoClue
}

func (r *wrappedRouter) GetOverrideTarget(tag string) (string, error) {
	if b, ok := r.inner.(routing.BalancerOverrider); ok {
		return b.GetOverrideTarget(tag)
	}
	return "", common.ErrNoClue
}

// ---------- Wrapped Outbound Manager & Handler ----------

type wrappedOutboundManager struct {
	inner   outbound.Manager
	tracker *Tracker
}

func (m *wrappedOutboundManager) Type() interface{} { return outbound.ManagerType() }
func (m *wrappedOutboundManager) Start() error      { return m.inner.Start() }
func (m *wrappedOutboundManager) Close() error      { return m.inner.Close() }
func (m *wrappedOutboundManager) RemoveHandler(ctx context.Context, tag string) error {
	return m.inner.RemoveHandler(ctx, tag)
}
func (m *wrappedOutboundManager) ListHandlers(ctx context.Context) []outbound.Handler {
	return m.inner.ListHandlers(ctx)
}
func (m *wrappedOutboundManager) GetDefaultHandler() outbound.Handler {
	return m.inner.GetDefaultHandler()
}
func (m *wrappedOutboundManager) GetHandler(tag string) outbound.Handler {
	return m.inner.GetHandler(tag)
}
func (m *wrappedOutboundManager) Select(selectors []string) []string {
	if hs, ok := m.inner.(outbound.HandlerSelector); ok {
		return hs.Select(selectors)
	}
	return nil
}

func (m *wrappedOutboundManager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	if handler == nil || handler.Tag() == "api-out" {
		return m.inner.AddHandler(ctx, handler)
	}
	wh := &wrappedHandler{
		inner:   handler,
		tracker: m.tracker,
		proto:   detectOutboundProto(handler),
	}
	return m.inner.AddHandler(ctx, wh)
}

func detectOutboundProto(h outbound.Handler) string {
	ps := h.ProxySettings()
	if ps == nil {
		return ""
	}
	t := ps.Type
	switch {
	case strings.Contains(t, ".blackhole."):
		return "blackhole"
	case strings.Contains(t, ".freedom."):
		return "freedom"
	case strings.Contains(t, ".vless."):
		return "vless"
	case strings.Contains(t, ".vmess."):
		return "vmess"
	case strings.Contains(t, ".trojan."):
		return "trojan"
	case strings.Contains(t, ".shadowsocks."):
		return "shadowsocks"
	case strings.Contains(t, ".socks."):
		return "socks"
	case strings.Contains(t, ".http."):
		return "http"
	case strings.Contains(t, ".hysteria."):
		return "hysteria2"
	case strings.Contains(t, ".wireguard."):
		return "wireguard"
	case strings.Contains(t, ".anytls."):
		return "anytls"
	case strings.Contains(t, ".tuic."):
		return "tuic"
	case strings.Contains(t, ".juicity."):
		return "juicity"
	case strings.Contains(t, ".dns."):
		return "dns"
	default:
		return ""
	}
}

type wrappedHandler struct {
	inner   outbound.Handler
	tracker *Tracker
	proto   string
}

func (h *wrappedHandler) Start() error                          { return h.inner.Start() }
func (h *wrappedHandler) Close() error                          { return h.inner.Close() }
func (h *wrappedHandler) Tag() string                           { return h.inner.Tag() }
func (h *wrappedHandler) SenderSettings() *serial.TypedMessage  { return h.inner.SenderSettings() }
func (h *wrappedHandler) ProxySettings() *serial.TypedMessage   { return h.inner.ProxySettings() }
func (h *wrappedHandler) GetOutbound() proxy.Outbound {
	if g, ok := h.inner.(proxy.GetOutbound); ok {
		return g.GetOutbound()
	}
	return nil
}

func (h *wrappedHandler) Dispatch(ctx context.Context, link *transport.Link) {
	if !h.tracker.Enabled() {
		h.inner.Dispatch(ctx, link)
		return
	}
	tc := traceFromContext(ctx)
	if tc == nil {
		h.inner.Dispatch(ctx, link)
		return
	}

	tag := h.inner.Tag()
	if tag == "api-out" {
		tc.releaseContent()
		h.inner.Dispatch(ctx, link)
		return
	}

	// Subsequent chained hop inside an already-started parent request
	// (dialerProxy redirect or proxySettings DialTaggedOutbound).
	if !tc.started.CompareAndSwap(false, true) {
		if id := tc.id.Load(); id > 0 {
			role := "dialerProxy"
			if h.proto == "freedom" {
				role = "direct"
			} else if h.proto == "blackhole" {
				role = "block"
			}
			h.tracker.appendHop(id, ChainHop{Tag: tag, Proto: h.proto, Role: role})
		}
		h.inner.Dispatch(ctx, link)
		return
	}

	tc.releaseContent()
	if !h.tracker.Enabled() {
		h.inner.Dispatch(ctx, link)
		return
	}

	inbound := session.InboundFromContext(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	content := session.ContentFromContext(ctx)
	ruleTag, _, _ := tc.snapshotMeta()
	if ruleTag == "" && tc.forcedTag != "" {
		ruleTag = "forced:exclude"
	}

	var origTarget, effTarget net.Destination
	if len(outbounds) > 0 {
		ob := outbounds[len(outbounds)-1]
		origTarget = ob.OriginalTarget
		effTarget = ob.Target
		if ob.RouteTarget.IsValid() && ob.RouteTarget.Address.Family().IsDomain() {
			effTarget = ob.RouteTarget
		}
	}
	if !effTarget.IsValid() {
		effTarget = origTarget
	}

	host := ""
	port := 0
	netStr := "TCP"
	if effTarget.IsValid() {
		if effTarget.Address != nil {
			host = effTarget.Address.String()
		}
		port = int(effTarget.Port)
		if effTarget.Network == net.Network_UDP {
			netStr = "UDP"
		}
	}
	origStr := ""
	sniffed := false
	if origTarget.IsValid() {
		origStr = origTarget.NetAddr()
		if origTarget.Address != nil && effTarget.Address != nil &&
			origTarget.Address.Family().IsIP() && effTarget.Address.Family().IsDomain() {
			sniffed = true
		}
	}

	var method, path, sniffProto string
	if content != nil {
		sniffProto = strings.ToLower(content.Protocol)
		method = content.Attribute(":method")
		path = content.Attribute(":path")
	}
	kind, protoLabel := classifyProtocol(netStr, sniffProto, method)

	hopRole := "outbound"
	status := "active"
	if h.proto == "blackhole" || tag == "block" {
		hopRole = "block"
		status = "blocked"
	} else if h.proto == "freedom" || tag == "direct" {
		hopRole = "direct"
	}

	var inTag, inProto, srcAddr string
	if inbound != nil {
		inTag = inbound.Tag
		inProto = inbound.Name
		if inbound.Source.IsValid() {
			srcAddr = inbound.Source.NetAddr()
		}
	}

	resolved := ""
	if hopRole == "direct" && origTarget.IsValid() && origTarget.Address != nil && origTarget.Address.Family().IsIP() {
		resolved = origTarget.Address.String()
	}

	rec := Record{
		TimestampMs:    tc.startedAt.UnixMilli(),
		Kind:           kind,
		Network:        netStr,
		Protocol:       protoLabel,
		Method:         method,
		Host:           host,
		Port:           port,
		Path:           path,
		OriginalTarget: origStr,
		Sniffed:        sniffed,
		Status:         status,
		InboundTag:     inTag,
		InboundProto:   inProto,
		SourceAddr:     srcAddr,
		RuleTag:        ruleTag,
		OutboundTag:    tag,
		Chain:          []ChainHop{{Tag: tag, Proto: h.proto, Role: hopRole}},
		Resolved:       resolved,
	}

	live := &liveHandle{startedAt: tc.startedAt}
	live.firstDownNano.Store(-1)

	id, tracked := h.tracker.beginRecord(rec, live)
	if !tracked {
		h.inner.Dispatch(ctx, link)
		return
	}
	tc.id.Store(id)

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	// Wrap link when preciseTraffic is on, or for plain HTTP/1.1 where we want
	// the HTTP response status code without disturbing splice on encrypted flows.
	dispatchLink := link
	if status == "active" && link != nil && (h.tracker.PreciseTraffic() || kind == "http") {
		if inbound != nil && h.tracker.PreciseTraffic() {
			// Only while capture + precise mode are both ON; default-off never touches CanSpliceCopy.
			inbound.CanSpliceCopy = 3
		}
		dispatchLink = &transport.Link{
			Reader: &countingReader{inner: link.Reader, live: live},
			Writer: &countingWriter{inner: link.Writer, live: live, parseHTTP: kind == "http"},
		}
	}

	live.setCancel(func() {
		connCancel()
		if link != nil {
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
		}
	})

	h.inner.Dispatch(connCtx, dispatchLink)

	_, _, errMsg := tc.snapshotMeta()
	h.tracker.finishRecord(id, live, "closed", errMsg, time.Since(tc.startedAt))
}

func classifyProtocol(network, sniffProto, method string) (kind, label string) {
	switch {
	case strings.HasPrefix(sniffProto, "http") || method != "":
		return "http", "HTTP/1.1"
	case strings.HasPrefix(sniffProto, "tls"):
		return "tls", "TLS"
	case strings.HasPrefix(sniffProto, "quic"):
		return "quic", "QUIC"
	case sniffProto == "bittorrent":
		if network == "UDP" {
			return "udp", "BitTorrent"
		}
		return "tcp", "BitTorrent"
	case network == "UDP":
		return "udp", "UDP"
	default:
		return "tcp", "TCP"
	}
}

// ---------- Zero-alloc Link Counters + HTTP/1.x Status Sniffing ----------

type countingReader struct {
	inner buf.Reader
	live  *liveHandle
}

func (r *countingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.inner.ReadMultiBuffer()
	if n := int64(mb.Len()); n > 0 {
		r.live.upBytes.Add(n)
	}
	return mb, err
}

func (r *countingReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	if tr, ok := r.inner.(buf.TimeoutReader); ok {
		mb, err := tr.ReadMultiBufferTimeout(d)
		if n := int64(mb.Len()); n > 0 {
			r.live.upBytes.Add(n)
		}
		return mb, err
	}
	return r.ReadMultiBuffer()
}

func (r *countingReader) Interrupt() { common.Interrupt(r.inner) }
func (r *countingReader) Close() error { return common.Close(r.inner) }

type countingWriter struct {
	inner     buf.Writer
	live      *liveHandle
	parseHTTP bool
	checked   atomic.Bool
}

func (w *countingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if n := int64(mb.Len()); n > 0 {
		if w.live.firstDownNano.Load() < 0 {
			w.live.firstDownNano.CompareAndSwap(-1, int64(time.Since(w.live.startedAt)))
		}
		if w.parseHTTP && !w.checked.Load() && w.checked.CompareAndSwap(false, true) {
			if code := parseHTTPStatusFromMultiBuffer(mb); code > 0 {
				w.live.httpStatus.CompareAndSwap(0, int32(code))
			}
		}
		w.live.downBytes.Add(n)
	}
	return w.inner.WriteMultiBuffer(mb)
}

func (w *countingWriter) Close() error { return common.Close(w.inner) }
func (w *countingWriter) Interrupt()   { common.Interrupt(w.inner) }

// parseHTTPStatusFromMultiBuffer inspects the first response status line
// ("HTTP/1.1 200 OK") without copying or mutating the buffer.
func parseHTTPStatusFromMultiBuffer(mb buf.MultiBuffer) int {
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		raw := b.Bytes()
		if len(raw) < 12 {
			return 0
		}
		if raw[0] != 'H' || raw[1] != 'T' || raw[2] != 'T' || raw[3] != 'P' || raw[4] != '/' {
			return 0
		}
		// Find first space after HTTP/x.y (typically index 8).
		sp := -1
		limit := min(len(raw), 16)
		for i := 5; i < limit; i++ {
			if raw[i] == ' ' {
				sp = i
				break
			}
		}
		if sp < 0 || sp+3 >= len(raw) {
			return 0
		}
		d0, d1, d2 := raw[sp+1], raw[sp+2], raw[sp+3]
		if d0 < '1' || d0 > '5' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9' {
			return 0
		}
		return int(d0-'0')*100 + int(d1-'0')*10 + int(d2-'0')
	}
	return 0
}

// ---------- xray-core Feature Registrations ----------

func init() {
	common.Must(common.RegisterConfig((*DispatcherConfig)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		raw, err := common.CreateObject(ctx, &xray_dispatcher.Config{})
		if err != nil {
			return nil, err
		}
		inner := raw.(routing.Dispatcher)
		wd := &wrappedDispatcher{inner: inner}
		if err := core.RequireFeatures(ctx, func(t *Tracker) {
			wd.tracker = t
		}); err != nil {
			return nil, err
		}
		return wd, nil
	}))

	common.Must(common.RegisterConfig((*RouterConfig)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		rc := cfg.(*RouterConfig)
		innerCfg := new(xray_router.Config)
		if len(rc.GetInner()) > 0 {
			if err := proto.Unmarshal(rc.GetInner(), innerCfg); err != nil {
				return nil, err
			}
		}
		raw, err := common.CreateObject(ctx, innerCfg)
		if err != nil {
			return nil, err
		}
		inner := raw.(routing.Router)
		wr := &wrappedRouter{inner: inner}
		if err := core.RequireFeatures(ctx, func(t *Tracker) {
			wr.tracker = t
		}); err != nil {
			return nil, err
		}
		return wr, nil
	}))

	common.Must(common.RegisterConfig((*OutboundManagerConfig)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		raw, err := common.CreateObject(ctx, &xray_proxyman.OutboundConfig{})
		if err != nil {
			return nil, err
		}
		inner := raw.(outbound.Manager)
		wm := &wrappedOutboundManager{inner: inner}
		if err := core.RequireFeatures(ctx, func(t *Tracker) {
			wm.tracker = t
		}); err != nil {
			return nil, err
		}
		return wm, nil
	}))
}
