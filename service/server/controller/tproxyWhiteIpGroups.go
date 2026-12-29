package controller

import (
	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func GetTproxyWhiteIpGroups(ctx *gin.Context) {
	resp := configure.GetTproxyWhiteIpGroups()
	countryCodes := resp.CountryCodes
	if countryCodes == nil {
		countryCodes = []string{}
	}
	customIps := resp.CustomIps
	if customIps == nil {
		customIps = []string{}
	}
	common.ResponseSuccess(ctx, gin.H{
		"countryCodes": countryCodes,
		"customIps":    customIps,
	})
}

func PutTproxyWhiteIpGroups(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	var data configure.TproxyWhiteIpGroups
	if err := ctx.ShouldBindJSON(&data); err != nil {
		common.ResponseError(ctx, badRequest("countryCodes and customIps", "request body must be {\"countryCodes\": [string], \"customIps\": [string]}"))
		return
	}
	normalized, err := configure.NormalizeTproxyWhiteIpGroups(data)
	if err != nil {
		common.ResponseError(ctx, badRequest("tproxyWhiteIpGroups", err.Error()))
		return
	}

	prev := configure.GetTproxyWhiteIpGroups()
	if err := configure.SetTproxyWhiteIpGroups(normalized.CountryCodes, normalized.CustomIps); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}

	if err := reloadTransparentProxyRulesFn(); err != nil {
		if rbErr := configure.RestoreTproxyWhiteIpGroups(prev); rbErr != nil {
			log.Warn("PutTproxyWhiteIpGroups: rollback DB failed: %v", rbErr)
		}
		if rbReloadErr := reloadTransparentProxyRulesFn(); rbReloadErr != nil {
			log.Warn("PutTproxyWhiteIpGroups: rollback transparent proxy rules failed: %v", rbReloadErr)
		}
		common.ResponseError(ctx, logError(err))
		return
	}

	common.ResponseSuccess(ctx, gin.H{
		"countryCodes": normalized.CountryCodes,
		"customIps":    normalized.CustomIps,
	})
}
