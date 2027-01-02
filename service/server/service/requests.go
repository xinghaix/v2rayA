package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

const (
	RequestMinCapacity    = 100
	RequestMaxCapacity    = 5000
	RequestMaxIdleTimeout = 86400
)

// EnrichedChainHop describes one hop in a request's proxy/DNS chain with
// human-readable node naming and optional static-dependency inference.
type EnrichedChainHop struct {
	Tag      string `json:"tag"`
	Label    string `json:"label"`
	Proto    string `json:"proto,omitempty"`
	Role     string `json:"role"`
	Inferred bool   `json:"inferred,omitempty"`
}

// EnrichedRequestRecord is a core RequestRecord enriched with template routing,
// proxy group, strategy, and human node metadata.
type EnrichedRequestRecord struct {
	ID             uint64             `json:"id"`
	Seq            uint64             `json:"seq"`
	TimestampMs    int64              `json:"timestampMs"`
	Kind           string             `json:"kind"`
	Network        string             `json:"network"`
	Protocol       string             `json:"protocol"`
	Method         string             `json:"method,omitempty"`
	Host           string             `json:"host"`
	Port           int                `json:"port"`
	Path           string             `json:"path,omitempty"`
	OriginalTarget string             `json:"originalTarget,omitempty"`
	Sniffed        bool               `json:"sniffed,omitempty"`
	Status         string             `json:"status"`
	HTTPStatus     int                `json:"httpStatus,omitempty"`
	DNSRCode       string             `json:"dnsRcode,omitempty"`
	TTFBMs         *float64           `json:"ttfbMs,omitempty"`
	DurationMs     float64            `json:"durationMs"`
	UpBytes        int64              `json:"upBytes"`
	DownBytes      int64              `json:"downBytes"`
	InboundTag     string             `json:"inboundTag"`
	InboundProto   string             `json:"inboundProto,omitempty"`
	SourceAddr     string             `json:"sourceAddr,omitempty"`
	RuleTag        string             `json:"ruleTag,omitempty"`
	RuleDesc       string             `json:"ruleDesc,omitempty"`
	Group          string             `json:"group,omitempty"`
	Strategy       string             `json:"strategy,omitempty"`
	OutboundTag    string             `json:"outboundTag,omitempty"`
	EffectiveNode  string             `json:"effectiveNode,omitempty"`
	EffectiveProto string             `json:"effectiveProto,omitempty"`
	Chain          []EnrichedChainHop `json:"chain,omitempty"`
	Resolved       string             `json:"resolved,omitempty"`
	FallbackNote   string             `json:"fallbackNote,omitempty"`
	Error          string             `json:"error,omitempty"`
}

// RequestsResponse is returned by GET /api/requests.
type RequestsResponse struct {
	Running  bool                    `json:"running"`
	State    v2ray.RequestState      `json:"state"`
	Records  []EnrichedRequestRecord `json:"records"`
	FullSync bool                    `json:"fullSync"`
}

// RequestConfigResponse is returned by PUT /api/requests/config and DELETE /api/requests.
type RequestConfigResponse struct {
	Running bool               `json:"running"`
	State   v2ray.RequestState `json:"state"`
}

// RequestCloseResponse is returned by POST /api/requests/close.
type RequestCloseResponse struct {
	Running bool `json:"running"`
	Closed  int  `json:"closed"`
}

var (
	queryRequestsFn     = v2ray.QueryRequests
	setRequestsConfigFn = v2ray.SetRequestsConfig
	clearRequestsFn     = v2ray.ClearRequests
	closeRequestsFn     = v2ray.CloseRequests
)

func GetRequests(ctx context.Context, sinceSeq uint64, limit int) (*RequestsResponse, error) {
	if limit < 0 || limit > RequestMaxCapacity {
		return nil, common.Coded("BAD_REQUEST", fmt.Errorf("limit must be between 0 and %d", RequestMaxCapacity), nil)
	}
	running, tmpl, resp, err := queryRequestsFn(ctx, v2ray.RequestQuery{
		SinceSeq: sinceSeq,
		Limit:    limit,
	})
	if err != nil {
		return nil, err
	}
	var meta *v2ray.ReqMeta
	if tmpl != nil {
		meta = tmpl.ReqMeta
	}
	records := make([]EnrichedRequestRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		records = append(records, EnrichRequestRecord(r, meta))
	}
	return &RequestsResponse{
		Running:  running,
		State:    resp.State,
		Records:  records,
		FullSync: resp.FullSync,
	}, nil
}

func UpdateRequestsConfig(ctx context.Context, patch v2ray.RequestConfigPatch) (*RequestConfigResponse, error) {
	if patch.Capacity != nil && (*patch.Capacity < RequestMinCapacity || *patch.Capacity > RequestMaxCapacity) {
		return nil, common.Coded("BAD_REQUEST", fmt.Errorf("capacity must be between %d and %d", RequestMinCapacity, RequestMaxCapacity), nil)
	}
	if patch.IdleTimeoutSec != nil && (*patch.IdleTimeoutSec < 0 || *patch.IdleTimeoutSec > RequestMaxIdleTimeout) {
		return nil, common.Coded("BAD_REQUEST", fmt.Errorf("idleTimeoutSec must be between 0 and %d", RequestMaxIdleTimeout), nil)
	}
	running, st, err := setRequestsConfigFn(ctx, patch)
	if err != nil {
		if err == v2ray.ErrReqLogNotRunning {
			return nil, common.Coded("CORE_NOT_RUNNING", err, nil)
		}
		return nil, err
	}
	return &RequestConfigResponse{
		Running: running,
		State:   *st,
	}, nil
}

func ClearRequests(ctx context.Context) (*RequestConfigResponse, error) {
	running, st, err := clearRequestsFn(ctx)
	if err != nil {
		return nil, err
	}
	return &RequestConfigResponse{
		Running: running,
		State:   *st,
	}, nil
}

func CloseRequests(ctx context.Context, req v2ray.RequestCloseRequest) (*RequestCloseResponse, error) {
	if !req.All && req.ID == 0 {
		return nil, common.Coded("BAD_REQUEST", fmt.Errorf("either id or all=true must be specified"), nil)
	}
	running, closed, err := closeRequestsFn(ctx, req)
	if err != nil {
		if err == v2ray.ErrReqLogNotRunning {
			return nil, common.Coded("CORE_NOT_RUNNING", err, nil)
		}
		return nil, err
	}
	return &RequestCloseResponse{
		Running: running,
		Closed:  closed,
	}, nil
}

// EnrichRequestRecord maps raw core rule/outbound tags onto human-readable
// 5-stage chain fields using the immutable Template ReqMeta snapshot.
func EnrichRequestRecord(raw v2ray.RequestRecord, meta *v2ray.ReqMeta) EnrichedRequestRecord {
	out := EnrichedRequestRecord{
		ID:             raw.ID,
		Seq:            raw.Seq,
		TimestampMs:    raw.TimestampMs,
		Kind:           raw.Kind,
		Network:        raw.Network,
		Protocol:       raw.Protocol,
		Method:         raw.Method,
		Host:           raw.Host,
		Port:           raw.Port,
		Path:           raw.Path,
		OriginalTarget: raw.OriginalTarget,
		Sniffed:        raw.Sniffed,
		Status:         raw.Status,
		HTTPStatus:     raw.HTTPStatus,
		DNSRCode:       raw.DNSRCode,
		TTFBMs:         raw.TTFBMs,
		DurationMs:     raw.DurationMs,
		UpBytes:        raw.UpBytes,
		DownBytes:      raw.DownBytes,
		InboundTag:     stripDualStackSuffix(raw.InboundTag),
		InboundProto:   raw.InboundProto,
		SourceAddr:     raw.SourceAddr,
		RuleTag:        raw.RuleTag,
		OutboundTag:    raw.OutboundTag,
		Resolved:       raw.Resolved,
		FallbackNote:   raw.FallbackNote,
		Error:          raw.Error,
	}

	if raw.Kind == "dns" {
		enrichDNSRecord(&out, raw, meta)
		return out
	}

	var ruleMeta v2ray.ReqRuleMeta
	var hasRule bool
	if meta != nil && raw.RuleTag != "" {
		ruleMeta, hasRule = meta.Rules[raw.RuleTag]
	}

	switch {
	case raw.RuleTag == "forced:exclude":
		out.RuleDesc = "forced:exclude (direct)"
		out.Group = "direct"
	case hasRule:
		out.RuleDesc = ruleMeta.RuleDesc
		out.Group = ruleMeta.TargetGroup
		out.Strategy = ruleMeta.Strategy
		if ruleMeta.UsesActiveDefault && meta.ActiveFallback != "" && out.FallbackNote == "" {
			out.FallbackNote = meta.ActiveFallback
		}
	case raw.RuleTag != "":
		out.RuleDesc = raw.RuleTag
	default:
		out.RuleDesc = "default"
	}

	var obMeta v2ray.ReqOutboundMeta
	var hasOB bool
	if meta != nil && raw.OutboundTag != "" {
		obMeta, hasOB = meta.Outbounds[raw.OutboundTag]
	}

	if out.Group == "" {
		if hasOB && obMeta.GroupName != "" {
			out.Group = obMeta.GroupName
		} else {
			out.Group = raw.OutboundTag
		}
	}

	if hasOB && obMeta.Isolated && out.FallbackNote == "" {
		out.FallbackNote = fmt.Sprintf("group %s has no valid nodes; isolated via blackhole", obMeta.Tag)
	}

	// Build enriched chain hops with human labels.
	needStaticDeps := meta != nil && hasOB && len(obMeta.StaticDeps) > 0
	var seenTags map[string]struct{}
	if needStaticDeps {
		seenTags = make(map[string]struct{}, len(raw.Chain)+2)
	}
	hops := make([]EnrichedChainHop, 0, len(raw.Chain))
	for _, h := range raw.Chain {
		label := h.Tag
		proto := h.Proto
		if meta != nil {
			if hm, ok := meta.Outbounds[h.Tag]; ok {
				if hm.NodeName != "" {
					label = hm.NodeName
				}
				if proto == "" {
					proto = hm.Protocol
				}
			}
		}
		if seenTags != nil {
			seenTags[h.Tag] = struct{}{}
		}
		hops = append(hops, EnrichedChainHop{
			Tag:   h.Tag,
			Label: cleanWrappedTag(label),
			Proto: proto,
			Role:  h.Role,
		})
	}

	// Complete static proxySettings chains when mux/pooling bypassed runtime re-entry.
	if needStaticDeps {
		inferred := collectStaticDeps(meta, raw.OutboundTag, seenTags)
		if len(inferred) > 0 {
			hops = append(inferred, hops...)
		}
	}
	out.Chain = hops

	// Stage 5: effective node & protocol.
	switch raw.OutboundTag {
	case "direct":
		out.EffectiveNode = "direct"
		out.EffectiveProto = "freedom"
	case "block":
		out.EffectiveNode = "block"
		out.EffectiveProto = "blackhole"
	default:
		if hasOB {
			out.EffectiveNode = cleanWrappedTag(obMeta.NodeName)
			out.EffectiveProto = obMeta.Protocol
		} else {
			out.EffectiveNode = cleanWrappedTag(raw.OutboundTag)
		}
		if out.EffectiveProto == "" && len(hops) > 0 {
			out.EffectiveProto = hops[len(hops)-1].Proto
		}
	}

	return out
}

func enrichDNSRecord(out *EnrichedRequestRecord, raw v2ray.RequestRecord, meta *v2ray.ReqMeta) {
	out.Group = "DNS"
	switch {
	case raw.RuleTag == "localhost":
		out.RuleDesc = "dns: localhost (RFC 6761)"
	case meta != nil && raw.RuleTag != "" && meta.DNSRules[raw.RuleTag] != "":
		out.RuleDesc = meta.DNSRules[raw.RuleTag]
	case raw.RuleTag != "":
		out.RuleDesc = "dns: " + raw.RuleTag
	default:
		out.RuleDesc = "dns: default"
	}

	hops := make([]EnrichedChainHop, 0, len(raw.Chain))
	for _, h := range raw.Chain {
		label := h.Tag
		proto := h.Proto
		if meta != nil && h.Role == "outbound" {
			if hm, ok := meta.Outbounds[h.Tag]; ok {
				if hm.NodeName != "" {
					label = hm.NodeName
				}
				if proto == "" {
					proto = hm.Protocol
				}
			}
		}
		hops = append(hops, EnrichedChainHop{
			Tag:   h.Tag,
			Label: cleanWrappedTag(label),
			Proto: proto,
			Role:  h.Role,
		})
	}
	out.Chain = hops

	switch raw.OutboundTag {
	case "cache":
		out.EffectiveNode = "DnsCache"
		out.EffectiveProto = "cache"
	case "block":
		out.EffectiveNode = "reject"
		out.EffectiveProto = "REFUSED"
	default:
		for _, h := range hops {
			if h.Role == "upstream" {
				out.EffectiveNode = h.Label
				out.EffectiveProto = h.Proto
				break
			}
		}
		if out.EffectiveNode == "" {
			if raw.OutboundTag != "" {
				out.EffectiveNode = raw.OutboundTag
			} else {
				out.EffectiveNode = "local"
			}
		}
	}
}

func collectStaticDeps(meta *v2ray.ReqMeta, startTag string, seen map[string]struct{}) []EnrichedChainHop {
	var hops []EnrichedChainHop
	visited := make(map[string]struct{}, 4)
	cur := startTag
	for depth := 0; depth < 4; depth++ {
		om, ok := meta.Outbounds[cur]
		if !ok || len(om.StaticDeps) == 0 {
			break
		}
		dep := om.StaticDeps[0]
		if _, loop := visited[dep]; loop {
			break
		}
		visited[dep] = struct{}{}
		if _, already := seen[dep]; !already {
			label := dep
			proto := ""
			if dm, exists := meta.Outbounds[dep]; exists {
				if dm.NodeName != "" {
					label = dm.NodeName
				}
				proto = dm.Protocol
			}
			hops = append([]EnrichedChainHop{{
				Tag:      dep,
				Label:    cleanWrappedTag(label),
				Proto:    proto,
				Role:     "proxySettings",
				Inferred: true,
			}}, hops...)
			seen[dep] = struct{}{}
		}
		cur = dep
	}
	return hops
}

func stripDualStackSuffix(tag string) string {
	tag = strings.TrimSuffix(tag, "_ipv4")
	tag = strings.TrimSuffix(tag, "_ipv6")
	return tag
}

func cleanWrappedTag(s string) string {
	if strings.HasPrefix(s, "『") && strings.HasSuffix(s, "』") {
		if inner := strings.TrimSuffix(strings.TrimPrefix(s, "『"), "』"); inner != "" {
			return inner
		}
	}
	return s
}
