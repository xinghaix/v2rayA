package controller

import (
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/server/service"
)

func PostCertPinRefresh(ctx *gin.Context) {
	var data struct {
		Which        *configure.NodeRef `json:"which"`
		Address      string             `json:"address"`
		Port         int                `json:"port"`
		SNI          string             `json:"sni"`
		Protocol     string             `json:"protocol"`
		Network      string             `json:"network"`
		ALPN         string             `json:"alpn"`
		Obfs         string             `json:"obfs"`
		ObfsPassword string             `json:"obfsPassword"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil {
		common.ResponseError(ctx, badRequest("certPin", "request body must be valid JSON"))
		return
	}

	if data.Which != nil {
		if data.Which.ID <= 0 || (data.Which.TYPE != configure.ServerType && data.Which.TYPE != configure.SubscriptionServerType) {
			common.ResponseError(ctx, badRequest("which", "which must specify a valid server or subscriptionServer with positive id"))
			return
		}
		service.ConfigurationMu.Lock()
		plan, err := service.PrepareNodeCertPinRefresh(*data.Which)
		service.ConfigurationMu.Unlock()
		if err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		probeRes, err := service.FetchPreparedNodeCertPin(ctx.Request.Context(), plan)
		if err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		release, ok := beginMutation(ctx)
		if !ok {
			return
		}
		defer release()

		res, err := service.CommitNodeCertPinRefresh(plan, probeRes)
		if err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		if res.Reloaded {
			bumpOutboundRev()
		}
		payload := buildTouchPayload()
		payload["certPin"] = res
		common.ResponseSuccess(ctx, payload)
		return
	}

	network := strings.ToLower(strings.TrimSpace(data.Network))
	if network == "" {
		switch strings.ToLower(strings.TrimSpace(data.Protocol)) {
		case "hysteria2", "hy2", "tuic", "juicity":
			network = "quic"
		default:
			network = "tcp"
		}
	}
	var alpn []string
	for _, item := range strings.Split(data.ALPN, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			alpn = append(alpn, trimmed)
		}
	}
	res, err := service.ProbeEndpointCertPin(ctx.Request.Context(), serverObj.CertPinTarget{
		Network:      network,
		Address:      data.Address,
		Port:         data.Port,
		ServerName:   data.SNI,
		ALPN:         alpn,
		Obfs:         strings.ToLower(strings.TrimSpace(data.Obfs)),
		ObfsPassword: data.ObfsPassword,
	})
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, gin.H{"certPin": res})
}
