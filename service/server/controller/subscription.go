package controller

import (
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/touch"
	"github.com/v2rayA/v2rayA/server/service"
)

/*修改Remarks*/
func PatchSubscription(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data struct {
		Subscription touch.Subscription `json:"subscription"`
	}
	err := ctx.ShouldBindJSON(&data)
	s := data.Subscription
	index := s.ID - 1
	if err != nil || s.TYPE != configure.SubscriptionType || index < 0 || index >= configure.GetLenSubscriptions() {
		common.ResponseError(ctx, badRequest("subscription", "request body must be a subscription item with _type \"subscription\" and an existing positive id"))
		return
	}
	err = service.ModifySubscriptionRemark(s)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	bumpOutboundRev()
	getTouch(ctx)
}

/*更新订阅*/
func PutSubscription(ctx *gin.Context) {
	var data struct {
		configure.NodeRef
		// BypassProxy selects a direct route for this one subscription fetch.
		// It records the user's consent to go direct; the server does not
		// check that the proxy route is actually unavailable.
		BypassProxy    bool    `json:"bypassProxy"`
		FetchMode      string  `json:"fetchMode"`
		UserAgent      *string `json:"userAgent"`
		ForceOverwrite bool    `json:"forceOverwrite"`
		Content        string  `json:"content"`
		Address        string  `json:"address"`
	}
	err := ctx.ShouldBindJSON(&data)
	index := data.ID - 1
	if err != nil || data.TYPE != configure.SubscriptionType || index < 0 {
		common.ResponseError(ctx, badRequest("subscription", "request body must be a subscription item with _type \"subscription\" and an existing positive id"))
		return
	}
	if err := configure.ValidateProxyMode(configure.ProxyMode(data.FetchMode), true); err != nil {
		common.ResponseError(ctx, badRequest("fetchMode", err))
		return
	}

	ua := ""
	uaSet := data.UserAgent != nil
	if uaSet {
		ua = *data.UserAgent
	}
	opts := service.SubscriptionFetchOptions{
		BypassProxy:    data.BypassProxy,
		FetchMode:      data.FetchMode,
		UserAgent:      ua,
		UserAgentSet:   uaSet,
		ForceOverwrite: data.ForceOverwrite,
		Content:        data.Content,
		Address:        data.Address,
	}

	// Phase 1: snapshot target metadata under ConfigurationMu briefly without
	// blocking other subscriptions during slow remote HTTP fetches.
	service.ConfigurationMu.Lock()
	subCount := configure.GetLenSubscriptions()
	if index >= subCount {
		service.ConfigurationMu.Unlock()
		common.ResponseError(ctx, badRequest("subscription", "request body must be a subscription item with _type \"subscription\" and an existing positive id"))
		return
	}
	plan, err := service.PrepareSubscriptionUpdate(index, opts)
	service.ConfigurationMu.Unlock()
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	defer plan.Release()

	// Phase 2: fetch/parse outside the global mutation lock so a slow or failing
	// subscription never stalls other subscriptions or UI operations.
	nodes, meta, result, err := service.FetchPreparedSubscription(ctx.Request.Context(), plan)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}

	// Phase 3: serialize only the DB commit and optional core reload.
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	fetchMeta, err := service.CommitSubscriptionUpdate(plan, nodes, meta, result, false)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	bumpOutboundRev()
	getTouchWithFetchMeta(ctx, fetchMeta)
}

func GetSubscriptionSnapshots(ctx *gin.Context) {
	id, err := strconv.Atoi(ctx.Query("id"))
	index := id - 1
	if err != nil || index < 0 || index >= configure.GetLenSubscriptions() {
		common.ResponseError(ctx, badRequest("id", "query parameter \"id\" must be an existing positive subscription id"))
		return
	}
	snapshots, err := service.ListSubscriptionSnapshots(index)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, gin.H{"snapshots": snapshots})
}

func PostSubscriptionRollback(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data struct {
		ID         int   `json:"id"`
		SnapshotID int64 `json:"snapshotId"`
	}
	err := ctx.ShouldBindJSON(&data)
	index := data.ID - 1
	if err != nil || index < 0 || index >= configure.GetLenSubscriptions() {
		common.ResponseError(ctx, badRequest("id", "request body must include an existing positive subscription \"id\""))
		return
	}
	fetchMeta, err := service.RollbackSubscription(index, data.SnapshotID)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	bumpOutboundRev()
	getTouchWithFetchMeta(ctx, fetchMeta)
}
