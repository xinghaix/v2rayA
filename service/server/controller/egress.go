package controller

import (
	"context"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/server/service"
)

var getEgressFunc = service.GetEgress

// GetEgress reports the host's direct (domestic) and active proxy public
// egress IPv4/IPv6 addresses and ISO country codes.
func GetEgress(ctx *gin.Context) {
	outbound := strings.TrimSpace(ctx.Query("outbound"))
	refreshRaw := strings.TrimSpace(ctx.Query("refresh"))
	refresh := refreshRaw == "1" || strings.EqualFold(refreshRaw, "true")

	res, err := getEgressFunc(ctx.Request.Context(), service.EgressOptions{
		Outbound: outbound,
		Refresh:  refresh,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, res)
}
