// SPDX-License-Identifier: MPL-2.0

package reqlog_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/v2rayA/v2raya-core/dns"
	"github.com/v2rayA/v2raya-core/hint/app/reqlog"
	_ "github.com/v2rayA/v2raya-core/hint/conf"
	_ "github.com/v2rayA/v2raya-core/main/distro/all"
	xray_core "github.com/xtls/xray-core/core"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func grpcCall(t *testing.T, conn *grpc.ClientConn, method string, reqBody any, respOut any) {
	t.Helper()
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			t.Fatalf("marshal req %s: %v", method, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out := new(wrapperspb.BytesValue)
	fullMethod := "/" + reqlog.ServiceName + "/" + method
	if err := conn.Invoke(ctx, fullMethod, wrapperspb.Bytes(payload), out); err != nil {
		t.Fatalf("grpc %s failed: %v", method, err)
	}
	if respOut != nil && len(out.GetValue()) > 0 {
		if err := json.Unmarshal(out.GetValue(), respOut); err != nil {
			t.Fatalf("unmarshal resp %s: %v", method, err)
		}
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestTrackerLifecycleBoundsAndDNS(t *testing.T) {
	tr := reqlog.NewTracker()
	defer tr.Close()

	st := tr.State()
	if st.Enabled || st.EstMemoryBytes != 0 || st.TotalCount != 0 {
		t.Fatalf("expected default-off zero-memory tracker, got %+v", st)
	}
	if tr.ShouldObserveDNS() {
		t.Fatalf("ShouldObserveDNS must be false when disabled")
	}

	// Recording DNS while disabled must be a no-op.
	tr.RecordDNS(dns.QueryTrace{
		Timestamp: time.Now(),
		Domain:    "ignored.example.com.",
		QType:     "A",
		RCode:     "NOERROR",
		Upstream:  "1.1.1.1:53",
	})
	if got := tr.Query(reqlog.QueryRequest{}); len(got.Records) != 0 {
		t.Fatalf("expected 0 records while disabled, got %d", len(got.Records))
	}

	// Enable with minimum bounded capacity = 100.
	st = tr.ApplyConfig(reqlog.ConfigPatch{
		Enabled:        boolPtr(true),
		Capacity:       intPtr(50), // clamped to MinCapacity (100)
		IncludeDNS:     boolPtr(true),
		PreciseTraffic: boolPtr(true),
		IdleTimeoutSec: intPtr(600),
	})
	if !st.Enabled || st.Capacity != reqlog.MinCapacity || !st.IncludeDNS || st.IdleTimeoutSec != 600 {
		t.Fatalf("unexpected enabled state: %+v", st)
	}
	if !tr.ShouldObserveDNS() {
		t.Fatalf("expected ShouldObserveDNS true when enabled and includeDns=true")
	}

	// Push 130 DNS queries into a 100-slot ring and verify eviction + truncation.
	longDomain := strings.Repeat("a", 300) + ".example.com."
	for i := 0; i < 130; i++ {
		domain := fmt.Sprintf("host-%03d.example.com.", i)
		if i == 129 {
			domain = longDomain
		}
		tr.RecordDNS(dns.QueryTrace{
			Timestamp:  time.Now(),
			ClientAddr: "127.0.0.1",
			Domain:     domain,
			QType:      "A",
			RCode:      "NOERROR",
			RuleID:     "dns-rule-1",
			Policy:     "fallback",
			Upstream:   "https://1.1.1.1/dns-query",
			ProxyTag:   "PROXY_US",
			Skipped:    []string{"8.8.8.8:53"},
			Answers:    []string{"93.184.216.34"},
			RTT:        14 * time.Millisecond,
		})
	}

	q := tr.Query(reqlog.QueryRequest{})
	if !q.FullSync || len(q.Records) != reqlog.MinCapacity {
		t.Fatalf("expected fullSync with %d records, got fullSync=%v len=%d", reqlog.MinCapacity, q.FullSync, len(q.Records))
	}
	if q.State.EvictedCount != 30 {
		t.Fatalf("expected 30 evicted records, got %d", q.State.EvictedCount)
	}
	if q.State.EstMemoryBytes <= 0 {
		t.Fatalf("expected positive memory estimate while enabled, got %d", q.State.EstMemoryBytes)
	}

	newest := q.Records[0]
	if len(newest.Host) > 255 {
		t.Fatalf("host was not truncated: len=%d", len(newest.Host))
	}
	if newest.Kind != "dns" || newest.DNSRCode != "NOERROR" || newest.OutboundTag != "PROXY_US" {
		t.Fatalf("unexpected newest DNS record: %+v", newest)
	}
	if !strings.Contains(newest.FallbackNote, "8.8.8.8:53") || len(newest.Chain) != 3 {
		t.Fatalf("expected skipped + upstream + outbound chain, got note=%q chain=%+v", newest.FallbackNote, newest.Chain)
	}

	// Cached DNS record & includeDns=false toggle.
	tr.RecordDNS(dns.QueryTrace{
		Timestamp: time.Now(),
		Domain:    "cached.example.com.",
		QType:     "AAAA",
		RCode:     "NOERROR",
		Cached:    true,
		Answers:   []string{"2001:db8::1"},
	})
	inc := tr.Query(reqlog.QueryRequest{SinceSeq: q.State.LatestSeq})
	if inc.FullSync || len(inc.Records) != 1 || inc.Records[0].DNSRCode != "CACHE" {
		t.Fatalf("unexpected incremental cache record: %+v", inc)
	}

	tr.ApplyConfig(reqlog.ConfigPatch{IncludeDNS: boolPtr(false)})
	tr.RecordDNS(dns.QueryTrace{Timestamp: time.Now(), Domain: "suppressed.example.com", QType: "A", RCode: "NOERROR"})
	if after := tr.Query(reqlog.QueryRequest{SinceSeq: inc.State.LatestSeq}); len(after.Records) != 0 {
		t.Fatalf("expected DNS recording suppressed when includeDns=false, got %d", len(after.Records))
	}

	// Clear drops all closed records.
	cleared := tr.Clear()
	if cleared.TotalCount != 0 || cleared.EvictedCount != 0 {
		t.Fatalf("expected empty ring after Clear, got %+v", cleared)
	}

	// Disabling releases ring & resets memory estimate to 0.
	off := tr.ApplyConfig(reqlog.ConfigPatch{Enabled: boolPtr(false)})
	if off.Enabled || off.EstMemoryBytes != 0 || off.TotalCount != 0 {
		t.Fatalf("expected 0 memory after disable, got %+v", off)
	}
}

func TestInProcessXrayRequestLogEndToEnd(t *testing.T) {
	// Start local HTTP target with normal 200, 403, and a controllable streaming endpoint.
	streamStarted := make(chan struct{}, 1)
	streamRelease := make(chan struct{})
	defer close(streamRelease)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello-ok-payload"))
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("denied"))
		case "/stream":
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				_, _ = w.Write([]byte("chunk-1\n"))
				fl.Flush()
			}
			select {
			case streamStarted <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-streamRelease:
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()

	apiPort := freeTCPPort(t)
	httpPort := freeTCPPort(t)

	cfgJSON := fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"api": {"tag": "api-out", "services": ["StatsService"]},
		"inbounds": [
			{
				"tag": "api-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "dokodemo-door",
				"settings": {"address": "127.0.0.1"}
			},
			{
				"tag": "http-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "http",
				"sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
			}
		],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
			{
				"tag": "relay-direct",
				"protocol": "freedom",
				"streamSettings": {"sockopt": {"dialerProxy": "direct"}}
			}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api-out"},
				{"type": "field", "ruleTag": "rule-block-ads", "domain": ["blocked.invalid"], "outboundTag": "block"},
				{"type": "field", "ruleTag": "rule-direct-local", "inboundTag": ["http-in"], "outboundTag": "direct"}
			]
		}
	}`, apiPort, httpPort)

	coreCfg, err := xray_core.LoadConfig("json", bytes.NewReader([]byte(cfgJSON)))
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	inst, err := xray_core.New(coreCfg)
	if err != nil {
		t.Fatalf("xray_core.New failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start failed: %v", err)
	}
	defer inst.Close()

	// Connect over real gRPC to RequestLogService.
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", apiPort), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc dial: %v", err)
	}
	defer conn.Close()

	var st reqlog.State
	grpcCall(t, conn, "GetState", nil, &st)
	if st.Enabled || st.EstMemoryBytes != 0 {
		t.Fatalf("expected default OFF over gRPC, got %+v", st)
	}

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpPort))
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}

	// Traffic while OFF should succeed with 0 captured entries.
	resp, err := client.Get(targetSrv.URL + "/ok")
	if err != nil {
		t.Fatalf("GET /ok while OFF failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 while OFF, got %d", resp.StatusCode)
	}

	var qOff reqlog.QueryResponse
	grpcCall(t, conn, "Query", reqlog.QueryRequest{}, &qOff)
	if len(qOff.Records) != 0 {
		t.Fatalf("expected 0 captured records while OFF, got %d", len(qOff.Records))
	}

	// Hot-enable via gRPC without restarting xray instance.
	grpcCall(t, conn, "SetConfig", reqlog.ConfigPatch{
		Enabled:        boolPtr(true),
		Capacity:       intPtr(200),
		PreciseTraffic: boolPtr(true),
	}, &st)
	if !st.Enabled || st.Capacity != 200 {
		t.Fatalf("expected enabled cap=200, got %+v", st)
	}

	// 1) Plain HTTP 200.
	resp, err = client.Get(targetSrv.URL + "/ok")
	if err != nil {
		t.Fatalf("GET /ok failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	// 2) Plain HTTP 403.
	resp, err = client.Post(targetSrv.URL+"/forbidden", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("POST /forbidden failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	// 3) Blocked domain via blackhole.
	respBlock, errBlock := client.Get("http://blocked.invalid/track")
	if errBlock == nil {
		respBlock.Body.Close()
	}

	// Poll briefly so async close finishes updating final statuses.
	var qOn reqlog.QueryResponse
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		grpcCall(t, conn, "Query", reqlog.QueryRequest{}, &qOn)
		if len(qOn.Records) >= 3 {
			allSettled := true
			for _, r := range qOn.Records {
				if r.Status == "active" {
					allSettled = false
				}
			}
			if allSettled {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if len(qOn.Records) < 3 {
		t.Fatalf("expected >=3 captured records, got %d: %+v", len(qOn.Records), qOn.Records)
	}

	var foundOK, found403, foundBlock bool
	for _, r := range qOn.Records {
		switch {
		case r.Path == "/ok":
			foundOK = true
			if r.Kind != "http" || r.Method != "GET" || r.HTTPStatus != 200 || r.RuleTag != "rule-direct-local" || r.OutboundTag != "direct" {
				t.Fatalf("unexpected /ok record: %+v", r)
			}
			if r.DownBytes <= 0 || r.UpBytes <= 0 || r.TTFBMs == nil {
				t.Fatalf("expected traffic and TTFB on /ok record: %+v", r)
			}
		case r.Path == "/forbidden":
			found403 = true
			if r.Method != "POST" || r.HTTPStatus != 403 {
				t.Fatalf("unexpected /forbidden record: %+v", r)
			}
		case r.Host == "blocked.invalid":
			foundBlock = true
			if r.Status != "blocked" || r.RuleTag != "rule-block-ads" || r.OutboundTag != "block" {
				t.Fatalf("unexpected blocked record: %+v", r)
			}
		}
	}
	if !foundOK || !found403 || !foundBlock {
		t.Fatalf("missing expected records: ok=%v 403=%v block=%v all=%+v", foundOK, found403, foundBlock, qOn.Records)
	}

	// 4) Active streaming connection + CloseConnection over gRPC.
	streamDone := make(chan error, 1)
	go func() {
		streamClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
		r, err := streamClient.Get(targetSrv.URL + "/stream")
		if err != nil {
			streamDone <- err
			return
		}
		defer r.Body.Close()
		_, err = io.ReadAll(r.Body)
		streamDone <- err
	}()

	select {
	case <-streamStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("stream endpoint did not start in time")
	}

	var activeID uint64
	var qStream reqlog.QueryResponse
	waitActive := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitActive) {
		grpcCall(t, conn, "Query", reqlog.QueryRequest{SinceSeq: qOn.State.LatestSeq}, &qStream)
		for _, r := range qStream.Records {
			if r.Path == "/stream" && r.Status == "active" {
				activeID = r.ID
				break
			}
		}
		if activeID > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if activeID == 0 {
		t.Fatalf("expected active /stream record, got %+v", qStream.Records)
	}

	var closeResp reqlog.CloseResponse
	grpcCall(t, conn, "CloseConnection", reqlog.CloseRequest{ID: activeID}, &closeResp)
	if closeResp.Closed != 1 {
		t.Fatalf("expected 1 closed active connection, got %+v", closeResp)
	}

	select {
	case <-streamDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("stream request did not terminate after CloseConnection")
	}

	// 5) Clear + hot disable frees memory immediately.
	grpcCall(t, conn, "Clear", nil, &st)
	if st.TotalCount != 0 {
		t.Fatalf("expected 0 records after Clear, got %+v", st)
	}
	grpcCall(t, conn, "SetConfig", reqlog.ConfigPatch{Enabled: boolPtr(false)}, &st)
	if st.Enabled || st.EstMemoryBytes != 0 {
		t.Fatalf("expected OFF & 0 memory after hot disable, got %+v", st)
	}
}

func TestTrackerResetForcesFullSyncForStaleCursors(t *testing.T) {
	tr := reqlog.NewTracker()
	defer tr.Close()

	tr.ApplyConfig(reqlog.ConfigPatch{Enabled: boolPtr(true)})
	tr.RecordDNS(dns.QueryTrace{
		Timestamp: time.Now(),
		Domain:    "before-clear.example.",
		QType:     "A",
		RCode:     "NOERROR",
		Upstream:  "u1",
		RuleID:    "rule-1",
	})
	view := tr.Query(reqlog.QueryRequest{})
	if len(view.Records) != 1 || !view.FullSync {
		t.Fatalf("initial query = (%d records, fullSync=%v), want (1, true)", len(view.Records), view.FullSync)
	}
	staleSeq := view.State.LatestSeq

	// Clear must force fullSync=true even when the history is now empty.
	tr.Clear()
	afterClear := tr.Query(reqlog.QueryRequest{SinceSeq: staleSeq})
	if !afterClear.FullSync || len(afterClear.Records) != 0 {
		t.Fatalf("after Clear: fullSync=%v records=%d, want (true, 0)", afterClear.FullSync, len(afterClear.Records))
	}

	// Subsequent poll with the new latestSeq returns to incremental mode.
	inc := tr.Query(reqlog.QueryRequest{SinceSeq: afterClear.State.LatestSeq})
	if inc.FullSync || len(inc.Records) != 0 {
		t.Fatalf("after syncing post-Clear cursor: fullSync=%v records=%d, want (false, 0)", inc.FullSync, len(inc.Records))
	}

	// Disable + re-enable between polls must also force fullSync=true.
	tr.RecordDNS(dns.QueryTrace{Timestamp: time.Now(), Domain: "before-toggle.example.", QType: "A", RCode: "NOERROR"})
	beforeToggle := tr.Query(reqlog.QueryRequest{SinceSeq: inc.State.LatestSeq})
	tr.ApplyConfig(reqlog.ConfigPatch{Enabled: boolPtr(false)})
	tr.ApplyConfig(reqlog.ConfigPatch{Enabled: boolPtr(true)})
	afterToggle := tr.Query(reqlog.QueryRequest{SinceSeq: beforeToggle.State.LatestSeq})
	if !afterToggle.FullSync || len(afterToggle.Records) != 0 {
		t.Fatalf("after disable/re-enable: fullSync=%v records=%d, want (true, 0)", afterToggle.FullSync, len(afterToggle.Records))
	}

	// Cursor higher than tracker seq (e.g. after core restart) must force fullSync=true.
	futureCursor := tr.Query(reqlog.QueryRequest{SinceSeq: afterToggle.State.LatestSeq + 99})
	if !futureCursor.FullSync {
		t.Fatalf("future cursor should force fullSync=true")
	}
}

