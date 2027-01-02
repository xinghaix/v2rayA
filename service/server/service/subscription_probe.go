package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
)

const subscriptionProbeTimeout = 5 * time.Second

var (
	errSubscriptionProbeSkipped = errors.New("probe skipped after healthy candidate")
	probeSubscriptionNodeFn     = probeSubscriptionServerWithContext
)

func probeSubscription(servers []serverObj.ServerObj, probeURL string) []subscriptionProbeResult {
	return probeSubscriptionWithContext(context.Background(), servers, probeURL)
}

func probeSubscriptionWithContext(ctx context.Context, servers []serverObj.ServerObj, probeURL string) []subscriptionProbeResult {
	return probeSubscriptionCandidates(ctx, servers, probeURL, true)
}

func probeClonedSubscriptionWithContext(ctx context.Context, servers []serverObj.ServerObj, probeURL string) []subscriptionProbeResult {
	return probeSubscriptionCandidates(ctx, servers, probeURL, false)
}

func probeSubscriptionCandidates(ctx context.Context, servers []serverObj.ServerObj, probeURL string, cloneEach bool) []subscriptionProbeResult {
	if len(servers) == 0 {
		return nil
	}
	results := make([]subscriptionProbeResult, len(servers))
	for i := range results {
		results[i].err = errSubscriptionProbeSkipped
	}

	probeCtx, cancelProbe := context.WithCancel(ctx)
	defer cancelProbe()

	probeOne := func(i int) bool {
		if probeCtx.Err() != nil {
			return false
		}
		node := servers[i]
		if cloneEach {
			node = cloneProbeNode(node)
		}
		latency, err := probeSubscriptionNodeFn(probeCtx, node, probeURL, subscriptionProbeTimeout)
		results[i] = subscriptionProbeResult{latency: latency, err: err}
		if err == nil {
			cancelProbe()
			return true
		}
		return false
	}

	// Probe the highest-priority candidate with a single temporary core first.
	// Healthy subscriptions (the common case) finish without spawning a second
	// concurrent core or scanning the remaining nodes.
	if probeOne(0) || len(servers) == 1 || probeCtx.Err() != nil {
		return results
	}

	// Only fan out when the first candidate failed; stop immediately once any
	// remaining candidate proves the subscription is still healthy.
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := min(2, len(servers)-1)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if probeCtx.Err() != nil {
					return
				}
				if probeOne(i) {
					return
				}
			}
		}()
	}
dispatch:
	for i := 1; i < len(servers); i++ {
		select {
		case <-probeCtx.Done():
			break dispatch
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	return results
}

// Configuration normalises some protocols in place. Probes therefore receive
// objects reconstructed from their links instead of pointers stored in the
// catalog. Plugin-managed nodes are deliberately left nil: configuring one can
// run an external process that cannot be cancelled by this worker.
func cloneProbeNode(server serverObj.ServerObj) serverObj.ServerObj {
	if server == nil {
		return nil
	}
	if _, plugin := server.(*serverObj.Plugin); plugin {
		return nil
	}
	clone, err := ResolveURL(server.ExportToURL())
	if err != nil {
		return nil
	}
	return clone
}

func cloneProbeNodes(servers []serverObj.ServerObj) []serverObj.ServerObj {
	clones := make([]serverObj.ServerObj, len(servers))
	for i, server := range servers {
		clones[i] = cloneProbeNode(server)
	}
	return clones
}

func probeSubscriptionServer(server serverObj.ServerObj, probeURL string, timeout time.Duration) (time.Duration, error) {
	return probeSubscriptionServerWithContext(context.Background(), server, probeURL, timeout)
}

func probeSubscriptionServerWithContext(parent context.Context, server serverObj.ServerObj, probeURL string, timeout time.Duration) (time.Duration, error) {
	if err := parent.Err(); err != nil {
		return 0, err
	}
	u, err := url.Parse(probeURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return 0, fmt.Errorf("invalid HTTP probe URL")
	}
	if server == nil {
		return 0, fmt.Errorf("server requires an external plugin and cannot be probed in isolation")
	}
	bin, err := where.GetV2rayBinPath()
	if err != nil {
		return 0, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	setting := configure.GetSettingNotNil()
	tmpl := v2ray.NewEmptyTemplate(setting)
	defer tmpl.Close()
	if err := tmpl.InsertMappingOutboundWithAutoPin(server, strconv.Itoa(port), false, 0, "http", setting.AutoPinSkipCertVerify); err != nil {
		return 0, err
	}
	tmpl.Inbounds[0].Listen = "127.0.0.1"
	// Candidate connections must not be intercepted by the main group's
	// transparent proxy, especially while that group is empty and blocking.
	tmpl.SetOutboundSockopt()
	tmpl.Routing.DomainStrategy = "AsIs"
	tmpl.Log = &coreObj.Log{Access: "none", Error: "none", Loglevel: "none"}
	file, err := os.CreateTemp("", "v2raya-subscription-*.json")
	if err != nil {
		return 0, err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(tmpl.ToConfigBytes()); err != nil {
		file.Close()
		return 0, err
	}
	if err = file.Close(); err != nil {
		return 0, err
	}
	startupTimeout := time.Duration(conf.GetEnvironmentConfig().CoreStartupTimeout) * time.Second
	if startupTimeout <= 0 {
		startupTimeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, startupTimeout+timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "--config="+file.Name())
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+asset.GetV2rayLocationAssetOverride(), "V2RAY_CONF_GEOLOADER=memconservative")
	listener.Close()
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	readyCtx, readyCancel := context.WithTimeout(ctx, startupTimeout)
	defer readyCancel()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	tryReady := func() bool {
		conn, e := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			return true
		}
		return false
	}
	if tryReady() {
		return probeHTTP(ctx, address, probeURL, timeout)
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return 0, fmt.Errorf("probe core exited before becoming ready")
		case <-readyCtx.Done():
			return 0, fmt.Errorf("probe core startup timeout")
		case <-ticker.C:
			if tryReady() {
				return probeHTTP(ctx, address, probeURL, timeout)
			}
		}
	}
}

func probeHTTP(ctx context.Context, proxyAddress, probeURL string, timeout time.Duration) (time.Duration, error) {
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddress})}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("probe returned HTTP %d", resp.StatusCode)
	}
	return time.Since(start), nil
}
