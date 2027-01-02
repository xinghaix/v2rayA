package controller

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/server/service"
)

type outboundStatusSnapshot struct {
	activeOutbound    string
	effectiveOutbound string
	rev               uint64
}

var (
	outboundStateMu  sync.RWMutex
	outboundRev      uint64
	inFlightSnapshot *outboundStatusSnapshot
)

func currentOutboundStatus() outboundStatusSnapshot {
	outboundStateMu.RLock()
	if inFlightSnapshot != nil {
		snap := *inFlightSnapshot
		outboundStateMu.RUnlock()
		return snap
	}
	rev := outboundRev
	outboundStateMu.RUnlock()
	return outboundStatusSnapshot{
		activeOutbound:    configure.GetActiveOutbound(),
		effectiveOutbound: configure.ResolveEffectiveOutbound(),
		rev:               rev,
	}
}

// currentOutboundStatusFromConnected reuses the already-filtered connected list
// from GenerateTouch so GET /api/touch does not re-query connected lists per outbound.
func currentOutboundStatusFromConnected(connected []*configure.Which) outboundStatusSnapshot {
	outboundStateMu.RLock()
	if inFlightSnapshot != nil {
		snap := *inFlightSnapshot
		outboundStateMu.RUnlock()
		return snap
	}
	rev := outboundRev
	outboundStateMu.RUnlock()
	order := configure.GetOutbounds()
	active := configure.GetActiveOutboundRaw()
	validActive := false
	for _, name := range order {
		if name == active {
			validActive = true
			break
		}
	}
	if !validActive {
		active = configure.DefaultOutboundName
	}
	available := make(map[string]struct{}, len(order))
	for _, w := range connected {
		out := w.Outbound
		if out == "" {
			out = configure.DefaultOutboundName
		}
		available[out] = struct{}{}
	}
	return outboundStatusSnapshot{
		activeOutbound:    active,
		effectiveOutbound: configure.ResolveEffectiveOutboundForAvailable(active, available, order),
		rev:               rev,
	}
}

func bumpOutboundRev() {
	outboundStateMu.Lock()
	outboundRev++
	outboundStateMu.Unlock()
}

func beginOutboundInFlight(prevActive, prevEffective string) func(committed bool) {
	outboundStateMu.Lock()
	inFlightSnapshot = &outboundStatusSnapshot{
		activeOutbound:    prevActive,
		effectiveOutbound: prevEffective,
		rev:               outboundRev,
	}
	outboundStateMu.Unlock()
	var once sync.Once
	return func(committed bool) {
		once.Do(func() {
			outboundStateMu.Lock()
			if committed {
				outboundRev++
			}
			inFlightSnapshot = nil
			outboundStateMu.Unlock()
		})
	}
}

func outboundExists(target string) bool {
	for _, name := range configure.GetOutbounds() {
		if name == target {
			return true
		}
	}
	return false
}

func GetOutbounds(ctx *gin.Context) {
	outbounds := configure.GetOutbounds()
	status := currentOutboundStatus()
	common.ResponseSuccess(ctx, gin.H{
		"outbounds":         outbounds,
		"activeOutbound":    status.activeOutbound,
		"effectiveOutbound": status.effectiveOutbound,
		"outboundRev":       status.rev,
	})
}

func PostOutbound(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	var data struct {
		Outbound string `json:"outbound"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil || strings.TrimSpace(data.Outbound) == "" {
		common.ResponseError(ctx, badRequest("outbound", "request body must be a JSON object with a non-empty \"outbound\" string"))
		return
	}
	name := strings.TrimSpace(data.Outbound)
	wasBlank := configure.IsBlankOutboundState()
	if err := configure.AddOutbound(name); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	if wasBlank {
		_ = configure.SetActiveOutbound(name)
	}
	bumpOutboundRev()
	GetOutbounds(ctx)
}

func PutOutboundActive(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	var data struct {
		Outbound string `json:"outbound"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil || strings.TrimSpace(data.Outbound) == "" {
		common.ResponseError(ctx, badRequest("outbound", "request body must be a JSON object with a non-empty \"outbound\" string"))
		return
	}
	target := data.Outbound
	if !outboundExists(target) {
		common.ResponseError(ctx, badRequest("outbound", fmt.Sprintf("outbound group %q does not exist", target)))
		return
	}

	previousRaw := configure.GetActiveOutboundRaw()
	previousActive := configure.GetActiveOutbound()
	previousEffective := configure.ResolveEffectiveOutbound()
	nextEffective := configure.ResolveEffectiveOutboundFor(target)
	runningTmpl := v2ray.ProcessManager.GetRunningTemplate()
	needReload := v2ray.ProcessManager.Running() && (runningTmpl == nil || runningTmpl.EffectiveOutbound != nextEffective)

	restoreActive := func() error {
		if previousRaw == "" {
			return configure.ResetActiveOutbound()
		}
		return configure.SetActiveOutbound(previousRaw)
	}

	if !needReload {
		if err := configure.SetActiveOutbound(target); err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		bumpOutboundRev()
		GetOutbounds(ctx)
		return
	}

	endInFlight := beginOutboundInFlight(previousActive, previousEffective)
	committed := false
	defer func() {
		endInFlight(committed)
	}()
	err := service.ApplyCoreConfig(func() func() error {
		return restoreActive
	}, func() error {
		return configure.SetActiveOutbound(target)
	})
	if err != nil {
		endInFlight(false)
		var failure *service.ApplyCoreConfigError
		if !errors.As(err, &failure) {
			common.ResponseError(ctx, logError(err))
			return
		}
		invalidConfigErr := fmt.Errorf("invalid config: %w", failure)
		common.ResponseError(ctx, common.Coded("INVALID_CONFIG", invalidConfigErr, map[string]interface{}{"detail": failure.Error()}))
		return
	}
	committed = true
	endInFlight(true)
	GetOutbounds(ctx)
}

type OutboundMemberOption struct {
	Link    string `json:"link"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Net     string `json:"net"`
}

func listOutboundMembers(outbound string) []OutboundMemberOption {
	if outbound == "" {
		outbound = configure.DefaultOutboundName
	}
	refs := configure.GetConnectedServersByOutbound(outbound)
	if refs == nil || refs.Len() == 0 {
		return []OutboundMemberOption{}
	}
	loc := configure.NewLocator()
	subs := loc.Subscriptions()
	out := make([]OutboundMemberOption, 0, refs.Len())
	seen := make(map[string]struct{}, refs.Len())
	for _, ref := range refs.Get() {
		if ref.TYPE == configure.SubscriptionServerType {
			if ref.Sub < 0 || ref.Sub >= len(subs) || subs[ref.Sub].Disabled {
				continue
			}
		}
		sr, err := loc.Locate(ref)
		if err != nil || sr == nil || sr.ServerObj == nil {
			continue
		}
		link := sr.ServerObj.ExportToURL()
		if link == "" {
			continue
		}
		if _, dup := seen[link]; dup {
			continue
		}
		seen[link] = struct{}{}
		addr := sr.ServerObj.GetHostname()
		if port := sr.ServerObj.GetPort(); port > 0 {
			addr = fmt.Sprintf("%s:%d", addr, port)
		}
		out = append(out, OutboundMemberOption{
			Link:    link,
			Name:    sr.ServerObj.GetName(),
			Address: addr,
			Net:     sr.ServerObj.GetProtocol(),
		})
	}
	return out
}

func stickySettingChangedPreferredOrType(prev, next configure.OutboundSetting) bool {
	if prev.Type != next.Type {
		return true
	}
	if next.Type == configure.StickyFailover {
		var prevPref, nextPref string
		if prev.StickyFailover != nil {
			prevPref = prev.StickyFailover.PreferredNode
		}
		if next.StickyFailover != nil {
			nextPref = next.StickyFailover.PreferredNode
		}
		if prevPref != nextPref {
			return true
		}
	}
	return false
}

func GetOutbound(ctx *gin.Context) {
	outbound := ctx.Query("outbound")
	setting := configure.GetOutboundSetting(outbound)
	common.ResponseSuccess(ctx, gin.H{
		"setting": setting,
		"members": listOutboundMembers(outbound),
	})
}

func PutOutbound(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	var data struct {
		Outbound string                    `json:"outbound"`
		Setting  configure.OutboundSetting `json:"setting"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil || data.Outbound == "" {
		common.ResponseError(ctx, badRequest("outbound", "request body must be a JSON object with a non-empty \"outbound\" string"))
		return
	}
	normalized, err := service.NormalizeOutboundSetting(data.Setting)
	if err != nil {
		common.ResponseError(ctx, badRequest("outbound setting", err.Error()))
		return
	}
	err = service.ApplyCoreConfig(func() func() error {
		previous := configure.GetOutboundSetting(data.Outbound)
		previousSticky := configure.GetOutboundStickyNode(data.Outbound)
		return func() error {
			if err := configure.SetOutboundSetting(data.Outbound, previous); err != nil {
				return err
			}
			return configure.SetOutboundStickyNode(data.Outbound, previousSticky)
		}
	}, func() error {
		previous := configure.GetOutboundSetting(data.Outbound)
		if err := configure.SetOutboundSetting(data.Outbound, normalized); err != nil {
			return err
		}
		if stickySettingChangedPreferredOrType(previous, normalized) {
			_ = configure.ClearOutboundStickyNode(data.Outbound)
		}
		return nil
	})
	if err != nil {
		var failure *service.ApplyCoreConfigError
		if !errors.As(err, &failure) {
			common.ResponseError(ctx, logError(err))
			return
		}
		invalidConfigErr := fmt.Errorf("invalid config: %w", failure)
		common.ResponseError(ctx, common.Coded("INVALID_CONFIG", invalidConfigErr, map[string]interface{}{"detail": failure.Error()}))
		return
	}
	service.ResetEgressCache()
	common.ResponseSuccess(ctx, nil)
}

func DeleteOutbound(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data struct {
		Outbound string `json:"outbound"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil || data.Outbound == "" {
		common.ResponseError(ctx, badRequest("outbound", "request body must be a JSON object with a non-empty \"outbound\" string"))
		return
	}
	if data.Outbound == "proxy" {
		common.ResponseError(ctx, logError("outbound \"proxy\" cannot be deleted"))
		return
	}

	// Check if any custom inbound is bound to this outbound group
	boundInbounds := configure.GetCustomInboundsByOutbound(data.Outbound)
	if len(boundInbounds) > 0 {
		names := make([]string, len(boundInbounds))
		for i, ci := range boundInbounds {
			names[i] = fmt.Sprintf("%s (port %d, %s)", ci.Tag, ci.Port, ci.Protocol)
		}
		common.ResponseError(ctx, logError(fmt.Errorf(
			"cannot delete outbound group '%s': the following custom inbounds are bound to it:\n%s\nPlease unbind them first",
			data.Outbound,
			strings.Join(names, "\n"),
		)))
		return
	}

	wasRunning := v2ray.ProcessManager.Running()
	previousMembers := configure.GetConnectedServersByOutbound(data.Outbound)
	previousSetting := configure.GetOutboundSetting(data.Outbound)
	previousActiveRaw := configure.GetActiveOutboundRaw()
	disconnected := false
	restoreOnFailure := func(cause error) error {
		var restoreErrs []string
		if restoreErr := configure.RestoreOutbound(data.Outbound, previousSetting, previousMembers, previousActiveRaw); restoreErr != nil {
			restoreErrs = append(restoreErrs, fmt.Sprintf("restore database: %v", restoreErr))
		}
		if wasRunning && (disconnected || !v2ray.ProcessManager.Running()) {
			if coreErr := v2ray.UpdateV2RayConfig(); coreErr != nil {
				restoreErrs = append(restoreErrs, fmt.Sprintf("restore running core: %v", coreErr))
			}
		}
		if len(restoreErrs) > 0 {
			return fmt.Errorf("%w (rollback failed: %s)", cause, strings.Join(restoreErrs, "; "))
		}
		return cause
	}

	if previousMembers != nil && previousMembers.Len() > 0 {
		if err := service.Disconnect(configure.NodeRef{Outbound: data.Outbound}, true); err != nil {
			common.ResponseError(ctx, logError(restoreOnFailure(err)))
			return
		}
		disconnected = true
	}
	if err := configure.RemoveOutbound(data.Outbound); err != nil {
		common.ResponseError(ctx, logError(restoreOnFailure(err)))
		return
	}
	bumpOutboundRev()
	GetOutbounds(ctx)
}

func PutOutboundConnections(ctx *gin.Context) {
	service.CancelStartupAutoStart()
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data struct {
		Outbound string `json:"outbound"`
		Touches  []struct {
			ID        int    `json:"id"`
			TYPE      string `json:"_type"`
			TYPEAlias string `json:"type"`
			Sub       *int   `json:"sub"`
			Outbound  string `json:"outbound"`
		} `json:"touches"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil {
		common.ResponseError(ctx, badRequest("outbound connections", "request body must be {\"outbound\": string, \"touches\": [...]}"))
		return
	}

	normalizeTouchType := func(raw string) (configure.TouchType, bool) {
		normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(raw, "_", ""), "-", ""))
		switch normalized {
		case "server":
			return configure.ServerType, true
		case "subscriptionserver":
			return configure.SubscriptionServerType, true
		default:
			return "", false
		}
	}

	whiches := make([]configure.NodeRef, 0, len(data.Touches))
	for i, w := range data.Touches {
		rawType := w.TYPE
		if rawType == "" {
			rawType = w.TYPEAlias
		}
		typ, ok := normalizeTouchType(rawType)
		if !ok {
			common.ResponseError(ctx, logError(fmt.Errorf("touches[%d]._type %q is not valid; expected server or subscriptionServer", i, rawType)))
			return
		}
		if w.ID <= 0 {
			common.ResponseError(ctx, logError(fmt.Errorf("touches[%d].id %d must be positive", i, w.ID)))
			return
		}
		sub := 0
		if w.Sub != nil {
			sub = *w.Sub
		}
		if typ == configure.SubscriptionServerType && sub < 0 {
			common.ResponseError(ctx, logError(fmt.Errorf("touches[%d].sub %d must be non-negative", i, sub)))
			return
		}
		if typ == configure.ServerType {
			sub = 0
		}
		whiches = append(whiches, configure.NodeRef{
			TYPE:     typ,
			ID:       w.ID,
			Sub:      sub,
			Outbound: data.Outbound,
		})
	}

	if err := service.ReplaceOutboundConnections(data.Outbound, whiches); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	bumpOutboundRev()
	getTouch(ctx)
}

// PutOutboundSelection chooses the member a group routes through alone, or
// returns the group to balancing when `which` is null. The member must be
// connected in that group.
func PutOutboundSelection(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data struct {
		Outbound string             `json:"outbound"`
		Which    *configure.NodeRef `json:"which"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil || data.Outbound == "" {
		common.ResponseError(ctx, badRequest("outbound selection", "request body must be {\"outbound\": string, \"which\": {...} | null}"))
		return
	}
	link := ""
	if data.Which != nil {
		data.Which.Outbound = data.Outbound
		if data.Which.TYPE == configure.ServerType {
			data.Which.Sub = 0
		}
		member := false
		if members := configure.GetConnectedServersByOutbound(data.Outbound); members != nil {
			for _, m := range members.Get() {
				if m.EqualTo(*data.Which) {
					member = true
					break
				}
			}
		}
		if !member {
			common.ResponseError(ctx, logError(fmt.Errorf("the node is not a member of outbound %q", data.Outbound)))
			return
		}
		sr, err := data.Which.LocateServerRaw()
		if err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		link = sr.ServerObj.ExportToURL()
	}
	err := service.ApplyCoreConfig(func() func() error {
		previous := configure.GetOutboundSetting(data.Outbound)
		return func() error { return configure.SetOutboundSetting(data.Outbound, previous) }
	}, func() error {
		setting := configure.GetOutboundSetting(data.Outbound)
		setting.Selected = link
		return configure.SetOutboundSetting(data.Outbound, setting)
	})
	if err != nil {
		var failure *service.ApplyCoreConfigError
		if !errors.As(err, &failure) {
			common.ResponseError(ctx, logError(err))
			return
		}
		common.ResponseError(ctx, common.Coded("INVALID_CONFIG", fmt.Errorf("invalid config: %w", failure.UpdateErr), map[string]interface{}{"detail": failure.UpdateErr.Error()}))
		return
	}
	bumpOutboundRev()
	getTouch(ctx)
}
