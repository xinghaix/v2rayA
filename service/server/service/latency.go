package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/common/httpClient"
	"github.com/v2rayA/v2rayA/common/resolv"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const HttpTestURL = "https://gstatic.com/generate_204"

func Ping(which []*configure.Which, timeout time.Duration) (_ []*configure.Which, err error) {
	var whiches = configure.NewWhiches(which)
	// Deduplicate whiches to Ping
	which = whiches.GetNonDuplicated()
	// Do not remove interception for a dashboard probe: unrelated traffic
	// could otherwise escape directly during this window. Only the probe's
	// TCP and DNS sockets bypass interception: marked on Linux, bound to
	// the physical egress interface for macOS and Windows TUN.
	dialer := httpClient.DirectDialer(timeout, v2ray.IsTransparentOn(configure.GetSettingNotNil()))
	type dnsCall struct {
		done  chan struct{}
		hosts []string
		err   error
	}
	var dnsMu sync.Mutex
	dnsCache := make(map[string]*dnsCall)
	lookupHost := func(host string) ([]string, error) {
		dnsMu.Lock()
		if call, ok := dnsCache[host]; ok {
			dnsMu.Unlock()
			<-call.done
			return call.hosts, call.err
		}
		call := &dnsCall{done: make(chan struct{})}
		dnsCache[host] = call
		dnsMu.Unlock()
		call.hosts, call.err = resolv.LookupHostWithDialer(host, dialer)
		close(call.done)
		return call.hosts, call.err
	}
	// Multi-threaded asynchronous ping with bounded concurrency
	const maxPingConcurrency = 64
	sem := make(chan struct{}, maxPingConcurrency)
	loc := configure.NewLocator()
	wg := new(sync.WaitGroup)
	for i, v := range which {
		if v.TYPE == configure.SubscriptionType { // subscriptions cannot be pinged
			continue
		}
		wg.Add(1)
		go func(i int) {
			sem <- struct{}{}
			defer func() {
				<-sem
				wg.Done()
			}()
			_ = which[i].PingWithDialerAndLookup(loc, timeout, dialer, lookupHost)
		}(i)
	}
	wg.Wait()
	for i := len(which) - 1; i >= 0; i-- {
		if which[i].TYPE == configure.SubscriptionType { // do not return subscriptionType
			which = append(which[:i], which[i+1:]...)
		}
	}
	return which, nil
}

func addHosts(tmpl *v2ray.Template, vms []serverObj.ServerObj) {
	// entries whose server could not be located are left nil by the caller
	located := vms[:0:0]
	for _, v := range vms {
		if v != nil {
			located = append(located, v)
		}
	}
	vms = located
	if tmpl.DNS == nil {
		tmpl.DNS = new(coreObj.DNS)
	}
	if tmpl.DNS.Hosts == nil {
		tmpl.DNS.Hosts = make(coreObj.Hosts)
	}
	const concurrency = 16
	dnsDialer := httpClient.DirectDialer(2*time.Second, v2ray.IsTransparentOn(tmpl.Setting))
	var mu sync.Mutex
	var limit = make(chan struct{}, concurrency)
	var wg = sync.WaitGroup{}
	seenHosts := make(map[string]struct{}, len(vms))
	for _, v := range vms {
		host := v.GetHostname()
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		if _, dup := seenHosts[host]; dup {
			continue
		}
		seenHosts[host] = struct{}{}
		wg.Add(1)
		go func(addr string) {
			limit <- struct{}{}
			defer func() {
				wg.Done()
				<-limit
			}()
			ips, err := resolv.LookupHostWithDialer(addr, dnsDialer)
			if err != nil {
				return
			}
			if len(ips) > 0 {
				ips = v2ray.FilterIPs(ips)
				if len(ips) == 0 {
					return
				}
				mu.Lock()
				tmpl.DNS.Hosts[addr] = ips
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()
}

func isCertPinFailureLatency(latency string) bool {
	switch latency {
	case "NOT STABLE", "PROXY ERROR", "INVALID":
		return true
	default:
		return false
	}
}

func runHTTPProbeBatch(
	ctx context.Context,
	which []*configure.Which,
	vms []serverObj.ServerObj,
	autoPinEnabled []bool,
	setting configure.Setting,
	timeout time.Duration,
	maxParallel int,
	showLog bool,
	customTestUrl string,
) error {
	setting.MuxOn = configure.No
	tmpl := v2ray.NewEmptyTemplate(&setting)
	defer tmpl.Close()
	inboundPortMap := make([]string, len(vms))
	listenAddr := "127.0.0.1"
	var toClose []io.Closer
	defer func() {
		for _, l := range toClose {
			_ = l.Close()
		}
	}()
	var probedVMs []serverObj.ServerObj
	for i, v := range vms {
		if which[i].Latency != "" || v == nil {
			continue
		}
		//find a TCP port for the TCP-only test socks inbound (udpSupport=false)
		t := time.Now()
		var port int
		for {
			l, err := net.Listen("tcp", listenAddr+":0")
			if err == nil {
				port = l.Addr().(*net.TCPAddr).Port
				toClose = append(toClose, l)
				break
			}
			if time.Since(t) > 3*time.Second {
				return fmt.Errorf("could not find a free local port for the latency test within 3 s")
			}
		}
		v2rayInboundPort := strconv.Itoa(port)
		pluginPort := 0
		if v.NeedPluginPort() {
			// find a port for the plugin
			for {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err == nil {
					toClose = append(toClose, l)
					port = l.Addr().(*net.TCPAddr).Port
					l2, err2 := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(port))
					if err2 == nil {
						toClose = append(toClose, l2)
						break
					}
				}
				if time.Since(t) > 3*time.Second {
					return fmt.Errorf("could not find a free local port for the latency test within 3 s")
				}
			}
			pluginPort = port
		}
		err := tmpl.InsertMappingOutboundWithAutoPin(v, v2rayInboundPort, false, pluginPort, "socks", autoPinEnabled[i])
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unsupported") {
				which[i].Latency = "UNSUPPORTED PROTOCOL"
			} else {
				which[i].Latency = err.Error()
			}
			continue
		}
		tmpl.Inbounds[len(tmpl.Inbounds)-1].Listen = listenAddr
		inboundPortMap[i] = v2rayInboundPort
		probedVMs = append(probedVMs, v)
	}
	for _, l := range toClose {
		_ = l.Close()
	}
	toClose = nil
	if len(tmpl.Inbounds) == 0 {
		return nil
	}
	time.Sleep(30 * time.Millisecond)
	tmpl.Routing.DomainStrategy = "AsIs"
	addHosts(tmpl, probedVMs)
	tmpl.SetOutboundSockopt()
	stop, err := startProbeCore(ctx, tmpl, inboundPortMap)
	if err != nil {
		return err
	}
	defer stop()
	//limit the concurrency
	wg := new(sync.WaitGroup)
	if maxParallel < 1 {
		maxParallel = 1
	}
	cc := make(chan interface{}, maxParallel)
	for i := range which {
		if inboundPortMap[i] == "" {
			if showLog && which[i].Latency != "" {
				log.Warn("Error[%v]%v: %v", i+1, which[i].Latency, which[i].Link)
			}
			continue
		}
		wg.Add(1)
		go func(i int) {
			select {
			case cc <- nil:
			case <-ctx.Done():
				wg.Done()
				return
			}
			defer func() { <-cc; wg.Done() }()
			httpLatency(ctx, which[i], inboundPortMap[i], timeout, customTestUrl)
			if showLog {
				log.Info("Test done[%v]%v: %v", i+1, which[i].Latency, which[i].Link)
			}
		}(i)
	}
	wg.Wait()
	return nil
}

func TestHttpLatency(ctx context.Context, which []*configure.Which, timeout time.Duration, maxParallel int, showLog bool, customTestUrl string) ([]*configure.Which, error) {
	if err := ValidateNodeProbe("proxy", customTestUrl); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var whiches = configure.NewWhiches(which)
	which = whiches.Get()
	for i := len(which) - 1; i >= 0; i-- {
		if which[i].TYPE == configure.SubscriptionType { // remove subscriptionType
			which = append(which[:i], which[i+1:]...)
		}
	}
	if len(which) == 0 {
		return which, nil
	}
	vms := make([]serverObj.ServerObj, len(which))
	//init vmessInfos
	loc := configure.NewLocator()
	subs := loc.Subscriptions()
	setting := *configure.GetSettingNotNil()
	autoPinEnabled := make([]bool, len(which))
	var pinTargets []serverObj.CertPinTarget
	for i := range which {
		which[i].Latency = ""
		sr, err := loc.Locate(&which[i].NodeRef)
		if err != nil {
			which[i].Latency = err.Error()
			continue
		}
		vms[i] = sr.ServerObj
		var sub *configure.SubscriptionRaw
		if which[i].TYPE == configure.SubscriptionServerType && which[i].Sub >= 0 && which[i].Sub < len(subs) {
			sub = &subs[which[i].Sub]
		}
		if configure.EffectiveAutoPinCert(&setting, sub) {
			autoPinEnabled[i] = true
			if target, ok := serverObj.ShouldAutoPin(sr.ServerObj); ok {
				pinTargets = append(pinTargets, target)
			}
		}
	}
	var initiallyProbed map[string]struct{}
	if len(pinTargets) > 0 {
		initiallyProbed = collectCertPinKeysNeedingProbe(pinTargets, certPinNow())
		_ = EnsureCertPins(ctx, pinTargets, false)
	}
	if err := runHTTPProbeBatch(ctx, which, vms, autoPinEnabled, setting, timeout, maxParallel, showLog, customTestUrl); err != nil {
		return nil, err
	}
	// If any auto-pinned node failed with an immediate proxy/TLS error using a
	// cached pin, re-probe its peer certificate once (bounded) and retry only
	// nodes whose certificate actually rotated.
	if ctx.Err() == nil && len(pinTargets) > 0 {
		var retryTargets []serverObj.CertPinTarget
		retryTargetKeys := make(map[int]string)
		seenRetry := make(map[string]struct{})
		for i, v := range vms {
			if !autoPinEnabled[i] || v == nil || !isCertPinFailureLatency(which[i].Latency) {
				continue
			}
			target, ok := serverObj.ShouldAutoPin(v)
			if !ok {
				continue
			}
			key := target.Key()
			if _, probed := initiallyProbed[key]; probed {
				continue
			}
			retryTargetKeys[i] = key
			if _, dup := seenRetry[key]; dup {
				continue
			}
			if len(retryTargets) >= certPinMonitorBatchLimit {
				continue
			}
			seenRetry[key] = struct{}{}
			retryTargets = append(retryTargets, target)
		}
		if len(retryTargets) > 0 {
			healCtx, healCancel := context.WithTimeout(ctx, 6*time.Second)
			changedKeys := EnsureCertPinsWithChangedKeys(healCtx, retryTargets, true)
			healCancel()
			if len(changedKeys) > 0 {
				ResetCertPinBackoff(changedKeys...)
				changedSet := make(map[string]struct{}, len(changedKeys))
				for _, k := range changedKeys {
					changedSet[k] = struct{}{}
				}
				retryCount := 0
				for idx, key := range retryTargetKeys {
					if _, changed := changedSet[key]; changed {
						which[idx].Latency = ""
						retryCount++
					}
				}
				if retryCount > 0 && ctx.Err() == nil {
					if err := runHTTPProbeBatch(ctx, which, vms, autoPinEnabled, setting, timeout, maxParallel, showLog, customTestUrl); err != nil && ctx.Err() == nil {
						log.Warn("[CertPin] retry latency pass after cert pin refresh failed: %v", err)
					}
				}
				TriggerCertPinConnectedReload(changedKeys...)
			}
		}
	}
	if ctx.Err() != nil {
		completed := make([]*configure.Which, 0, len(which))
		for _, w := range which {
			if w.Latency != "" {
				completed = append(completed, w)
			}
		}
		which = completed
	}
	if err := configure.NewWhiches(which).SaveLatencies(); err != nil {
		return nil, fmt.Errorf("failed to save the latency test result: %v", err)
	}
	return which, ctx.Err()
}
func httpLatency(ctx context.Context, which *configure.Which, port string, timeout time.Duration, customTestUrl string) {
	c, err := httpClient.GetHttpClientWithProxy("socks5://127.0.0.1:" + port)
	if err != nil {
		which.Latency = "SYSTEM ERROR"
		return
	}
	defer c.CloseIdleConnections()
	c.Timeout = timeout
	t := time.Now()
	// NOT follow redirects
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	testUrl := HttpTestURL
	if len(customTestUrl) != 0 {
		testUrl = customTestUrl
	}
	req, err := http.NewRequestWithContext(ctx, "GET", testUrl, nil)
	if err != nil {
		which.Latency = "SYSTEM ERROR"
		return
	}
	//req, _ := http.NewRequest("GET", "http://www.gstatic.com/generate_204", nil)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("Connection", "close")
	req.Header.Set("User-Agent", "curl/7.70.0")
	resp, err := c.Do(req)
	if err != nil && ctx.Err() != nil {
		return
	}
	setHTTPLatencyResult(which, resp, err, t)
}

func setHTTPLatencyResult(which *configure.Which, resp *http.Response, err error, started time.Time) {
	if resp != nil {
		defer resp.Body.Close()
	}
	if resp == nil && err == nil {
		which.Latency = "SYSTEM ERROR"
		return
	}
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				which.Latency = "TIMEOUT"
				return
			}
			var recErr tls.RecordHeaderError
			if errors.As(err, &recErr) {
				which.Latency = "INVALID"
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				which.Latency = "NOT STABLE"
				return
			}
			log.Debug("HTTP latency proxy request failed: %T", err)
			which.Latency = "PROXY ERROR"
		} else {
			which.Latency = "BAD RESPONSE"
		}
		return
	}
	which.Latency = fmt.Sprintf("%.0fms", time.Since(started).Seconds()*1000)
}

func isSupportedObj(obj serverObj.ServerObj) (bool, error) {
	if obj == nil {
		return false, fmt.Errorf("server object is nil")
	}
	variant, coreVersion, _ := where.GetV2rayServiceVersion()
	if _, err := obj.Configuration(serverObj.PriorInfo{
		Variant:     variant,
		CoreVersion: coreVersion,
		Tag:         "outbound1",
	}); err != nil {
		return false, err
	}
	return true, nil
}
