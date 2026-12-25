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
	getTouch(ctx)
}

/*更新订阅*/
func PutSubscription(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()

	var data struct {
		configure.NodeRef
		// BypassProxy selects a direct route for this one subscription fetch.
		// It records the user's consent to go direct; the server does not
		// check that the proxy route is actually unavailable.
		BypassProxy    bool   `json:"bypassProxy"`
		FetchMode      string `json:"fetchMode"`
		UserAgent      string `json:"userAgent"`
		ForceOverwrite bool   `json:"forceOverwrite"`
		Content        string `json:"content"`
		Address        string `json:"address"`
	}
	err := ctx.ShouldBindJSON(&data)
	index := data.ID - 1
	if err != nil || data.TYPE != configure.SubscriptionType || index < 0 || index >= configure.GetLenSubscriptions() {
		common.ResponseError(ctx, badRequest("subscription", "request body must be a subscription item with _type \"subscription\" and an existing positive id"))
		return
	}
	fetchMeta, err := service.UpdateSubscriptionDetailed(index, false, service.SubscriptionFetchOptions{
		BypassProxy:    data.BypassProxy,
		FetchMode:      data.FetchMode,
		UserAgent:      data.UserAgent,
		ForceOverwrite: data.ForceOverwrite,
		Content:        data.Content,
		Address:        data.Address,
	})
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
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
	getTouchWithFetchMeta(ctx, fetchMeta)
}
