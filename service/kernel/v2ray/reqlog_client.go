package v2ray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const reqLogServiceName = "v2raya.core.app.reqlog.RequestLogService"

// RequestChainHop mirrors core/hint/app/reqlog.ChainHop.
type RequestChainHop struct {
	Tag   string `json:"tag"`
	Proto string `json:"proto,omitempty"`
	Role  string `json:"role"`
}

// RequestRecord mirrors core/hint/app/reqlog.Record.
type RequestRecord struct {
	ID             uint64            `json:"id"`
	Seq            uint64            `json:"seq"`
	TimestampMs    int64             `json:"timestampMs"`
	Kind           string            `json:"kind"`
	Network        string            `json:"network"`
	Protocol       string            `json:"protocol"`
	Method         string            `json:"method,omitempty"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	Path           string            `json:"path,omitempty"`
	OriginalTarget string            `json:"originalTarget,omitempty"`
	Sniffed        bool              `json:"sniffed,omitempty"`
	Status         string            `json:"status"`
	HTTPStatus     int               `json:"httpStatus,omitempty"`
	DNSRCode       string            `json:"dnsRcode,omitempty"`
	TTFBMs         *float64          `json:"ttfbMs,omitempty"`
	DurationMs     float64           `json:"durationMs"`
	UpBytes        int64             `json:"upBytes"`
	DownBytes      int64             `json:"downBytes"`
	InboundTag     string            `json:"inboundTag"`
	InboundProto   string            `json:"inboundProto,omitempty"`
	SourceAddr     string            `json:"sourceAddr,omitempty"`
	RuleTag        string            `json:"ruleTag,omitempty"`
	OutboundTag    string            `json:"outboundTag,omitempty"`
	Chain          []RequestChainHop `json:"chain,omitempty"`
	Resolved       string            `json:"resolved,omitempty"`
	FallbackNote   string            `json:"fallbackNote,omitempty"`
	Error          string            `json:"error,omitempty"`
}

// RequestState mirrors core/hint/app/reqlog.State.
type RequestState struct {
	Enabled        bool   `json:"enabled"`
	Capacity       int    `json:"capacity"`
	MaxActive      int    `json:"maxActive"`
	IncludeDNS     bool   `json:"includeDns"`
	PreciseTraffic bool   `json:"preciseTraffic"`
	IdleTimeoutSec int    `json:"idleTimeoutSec"`
	ActiveCount    int    `json:"activeCount"`
	TotalCount     int    `json:"totalCount"`
	EvictedCount   uint64 `json:"evictedCount"`
	LatestSeq      uint64 `json:"latestSeq"`
	EstMemoryBytes int64  `json:"estMemoryBytes"`
}

// RequestConfigPatch mirrors core/hint/app/reqlog.ConfigPatch.
type RequestConfigPatch struct {
	Enabled        *bool `json:"enabled,omitempty"`
	Capacity       *int  `json:"capacity,omitempty"`
	IncludeDNS     *bool `json:"includeDns,omitempty"`
	PreciseTraffic *bool `json:"preciseTraffic,omitempty"`
	IdleTimeoutSec *int  `json:"idleTimeoutSec,omitempty"`
}

// RequestQuery mirrors core/hint/app/reqlog.QueryRequest.
type RequestQuery struct {
	SinceSeq uint64 `json:"sinceSeq,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// RequestQueryResponse mirrors core/hint/app/reqlog.QueryResponse.
type RequestQueryResponse struct {
	State    RequestState    `json:"state"`
	Records  []RequestRecord `json:"records"`
	FullSync bool            `json:"fullSync"`
}

// RequestCloseRequest mirrors core/hint/app/reqlog.CloseRequest.
type RequestCloseRequest struct {
	ID  uint64 `json:"id,omitempty"`
	All bool   `json:"all,omitempty"`
}

// RequestCloseResponse mirrors core/hint/app/reqlog.CloseResponse.
type RequestCloseResponse struct {
	Closed int `json:"closed"`
}

// ErrReqLogNotRunning indicates the proxy core is not running.
var ErrReqLogNotRunning = errors.New("core is not running")

type coreAPIConnPool struct {
	mu    sync.Mutex
	conns map[int]*grpc.ClientConn
}

const reqLogMaxRecvMsgSize = 32 << 20

var defaultCoreAPIPool coreAPIConnPool

func (p *coreAPIConnPool) get(port int) (*grpc.ClientConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if conn := p.conns[port]; conn != nil {
		return conn, nil
	}
	conn, err := grpc.NewClient(
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(reqLogMaxRecvMsgSize)),
	)
	if err != nil {
		return nil, err
	}
	if p.conns == nil {
		p.conns = make(map[int]*grpc.ClientConn, 2)
	}
	p.conns[port] = conn
	return conn, nil
}

func (p *coreAPIConnPool) reset(port int, conn *grpc.ClientConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur := p.conns[port]; cur != nil && (conn == nil || cur == conn) {
		_ = cur.Close()
		delete(p.conns, port)
	}
}

func (p *coreAPIConnPool) closePort(port int) {
	p.reset(port, nil)
}

func invokeReqLog(ctx context.Context, apiPort int, method string, reqBody any, respOut any) error {
	if apiPort <= 0 {
		return ErrReqLogNotRunning
	}
	conn, err := defaultCoreAPIPool.get(apiPort)
	if err != nil {
		return err
	}
	var payload []byte
	if reqBody != nil {
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out := new(wrapperspb.BytesValue)
	fullMethod := "/" + reqLogServiceName + "/" + method
	if err := conn.Invoke(callCtx, fullMethod, wrapperspb.Bytes(payload), out); err != nil {
		if st, ok := status.FromError(err); ok && (st.Code() == codes.Unavailable || st.Code() == codes.DeadlineExceeded) {
			defaultCoreAPIPool.reset(apiPort, conn)
		}
		return fmt.Errorf("reqlog %s: %w", method, err)
	}
	if respOut != nil && len(out.GetValue()) > 0 {
		if err := json.Unmarshal(out.GetValue(), respOut); err != nil {
			return fmt.Errorf("reqlog %s decode: %w", method, err)
		}
	}
	return nil
}

// DefaultRequestState returns the default-off state reported while core is stopped.
func DefaultRequestState() RequestState {
	return RequestState{
		Enabled:        false,
		Capacity:       1000,
		MaxActive:      2000,
		IncludeDNS:     true,
		PreciseTraffic: true,
		IdleTimeoutSec: 1800,
	}
}

// QueryRequests fetches live request state and incremental/full records from the running core.
func QueryRequests(ctx context.Context, q RequestQuery) (bool, *Template, *RequestQueryResponse, error) {
	tmpl := ProcessManager.GetRunningTemplate()
	if tmpl == nil || tmpl.ApiPort <= 0 || !ProcessManager.ServiceRunning() {
		return false, nil, &RequestQueryResponse{State: DefaultRequestState(), FullSync: true}, nil
	}
	var resp RequestQueryResponse
	if err := invokeReqLog(ctx, tmpl.ApiPort, "Query", q, &resp); err != nil {
		return true, tmpl, nil, err
	}
	return true, tmpl, &resp, nil
}

// SetRequestsConfig hot-updates request capture settings without restarting core.
func SetRequestsConfig(ctx context.Context, patch RequestConfigPatch) (bool, *RequestState, error) {
	tmpl := ProcessManager.GetRunningTemplate()
	if tmpl == nil || tmpl.ApiPort <= 0 || !ProcessManager.ServiceRunning() {
		return false, nil, ErrReqLogNotRunning
	}
	var st RequestState
	if err := invokeReqLog(ctx, tmpl.ApiPort, "SetConfig", patch, &st); err != nil {
		return true, nil, err
	}
	return true, &st, nil
}

// ClearRequests clears historical records from the running core's ring buffer.
func ClearRequests(ctx context.Context) (bool, *RequestState, error) {
	tmpl := ProcessManager.GetRunningTemplate()
	if tmpl == nil || tmpl.ApiPort <= 0 || !ProcessManager.ServiceRunning() {
		st := DefaultRequestState()
		return false, &st, nil
	}
	var st RequestState
	if err := invokeReqLog(ctx, tmpl.ApiPort, "Clear", nil, &st); err != nil {
		return true, nil, err
	}
	return true, &st, nil
}

// CloseRequests disconnects one active connection by ID or all active connections.
func CloseRequests(ctx context.Context, req RequestCloseRequest) (bool, int, error) {
	tmpl := ProcessManager.GetRunningTemplate()
	if tmpl == nil || tmpl.ApiPort <= 0 || !ProcessManager.ServiceRunning() {
		return false, 0, ErrReqLogNotRunning
	}
	var resp RequestCloseResponse
	if err := invokeReqLog(ctx, tmpl.ApiPort, "CloseConnection", req, &resp); err != nil {
		return true, 0, err
	}
	return true, resp.Closed, nil
}
