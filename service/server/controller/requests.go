package controller

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/server/service"
)

var (
	getRequestsFunc          = service.GetRequests
	updateRequestsConfigFunc = service.UpdateRequestsConfig
	clearRequestsFunc        = service.ClearRequests
	closeRequestsFunc        = service.CloseRequests
)

// GetRequests returns live capture state and enriched request/chain records.
func GetRequests(ctx *gin.Context) {
	var sinceSeq uint64
	if raw := strings.TrimSpace(ctx.Query("sinceSeq")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			common.ResponseError(ctx, badRequest("sinceSeq", "sinceSeq must be a non-negative integer"))
			return
		}
		sinceSeq = v
	}

	var limit int
	if raw := strings.TrimSpace(ctx.Query("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > service.RequestMaxCapacity {
			common.ResponseError(ctx, badRequest("limit", "limit must be between 0 and 5000"))
			return
		}
		limit = v
	}

	res, err := getRequestsFunc(ctx.Request.Context(), sinceSeq, limit)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, res)
}

// PutRequestsConfig hot-updates capture settings without restarting the core.
func PutRequestsConfig(ctx *gin.Context) {
	var patch v2ray.RequestConfigPatch
	if err := ctx.ShouldBindJSON(&patch); err != nil {
		common.ResponseError(ctx, badRequest("body", "invalid request config payload"))
		return
	}
	res, err := updateRequestsConfigFunc(ctx.Request.Context(), patch)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, res)
}

// DeleteRequests clears historical records from the bounded ring buffer.
func DeleteRequests(ctx *gin.Context) {
	res, err := clearRequestsFunc(ctx.Request.Context())
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, res)
}

// PostCloseRequests disconnects one active connection by id or all active connections.
func PostCloseRequests(ctx *gin.Context) {
	var req v2ray.RequestCloseRequest
	if err := ctx.ShouldBindJSON(&req); err != nil {
		common.ResponseError(ctx, badRequest("body", "invalid close request payload"))
		return
	}
	res, err := closeRequestsFunc(ctx.Request.Context(), req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, res)
}
