package controller

import (
	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/netTools"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

var (
	reloadTransparentProxyRulesFn = func() error {
		return v2ray.ProcessManager.ReloadTransparentProxyRules()
	}
	discoverLanNeighborsFn = netTools.DiscoverLanNeighbors
)

func GetTproxyLanClients(ctx *gin.Context) {
	cfg := configure.GetTproxyLanClients()
	common.ResponseSuccess(ctx, gin.H{
		"mode":       cfg.Mode,
		"proxyLocal": cfg.ShouldProxyLocal(),
		"entries":    cfg.Entries,
	})
}

func PutTproxyLanClients(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data configure.TproxyLanClients
	if err := ctx.ShouldBindJSON(&data); err != nil {
		common.ResponseError(ctx, badRequest("mode and entries", "request body must be {\"mode\": \"all|allow|deny\", \"entries\": [...]}"))
		return
	}
	normalized, err := configure.NormalizeTproxyLanClients(data)
	if err != nil {
		common.ResponseError(ctx, badRequest("tproxyLanClients", err.Error()))
		return
	}

	prev := configure.GetTproxyLanClients()
	if err := configure.SetTproxyLanClients(normalized); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}

	if err := reloadTransparentProxyRulesFn(); err != nil {
		if rbErr := configure.SetTproxyLanClients(prev); rbErr != nil {
			log.Warn("PutTproxyLanClients: rollback DB failed: %v", rbErr)
		}
		if rbReloadErr := reloadTransparentProxyRulesFn(); rbReloadErr != nil {
			log.Warn("PutTproxyLanClients: rollback transparent proxy rules failed: %v", rbReloadErr)
		}
		common.ResponseError(ctx, logError(err))
		return
	}

	common.ResponseSuccess(ctx, gin.H{
		"mode":       normalized.Mode,
		"proxyLocal": normalized.ShouldProxyLocal(),
		"entries":    normalized.Entries,
	})
}

func GetTproxyLanNeighbors(ctx *gin.Context) {
	neighbors, supported, err := discoverLanNeighborsFn(ctx.Request.Context())
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	if neighbors == nil {
		neighbors = []netTools.LanNeighbor{}
	}
	common.ResponseSuccess(ctx, gin.H{
		"neighbors": neighbors,
		"supported": supported,
	})
}
