package controller

import (
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset/dat"
)

func GetGFWList(ctx *gin.Context) {
	common.ResponseSuccess(ctx, gin.H{
		"downloadLink": configure.GetGFWListCustomLink(),
	})
}

func PutGFWList(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	var data struct {
		DownloadLink string `json:"downloadLink"`
		SaveOnly     bool   `json:"saveOnly"`
	}
	err := ctx.ShouldBindJSON(&data)
	if err != nil {
		common.ResponseError(ctx, badRequest("downloadLink", "request body must be {\"downloadLink\": string}"))
		return
	}
	downloadLink := strings.TrimSpace(data.DownloadLink)
	if err := configure.ValidateGFWListCustomLink(downloadLink); err != nil {
		common.ResponseError(ctx, badRequest("downloadLink", err))
		return
	}
	if data.SaveOnly {
		if err := configure.SetGFWListCustomLink(downloadLink); err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		common.ResponseSuccess(ctx, gin.H{
			"downloadLink": downloadLink,
		})
		return
	}
	localGFWListVersion, err := dat.CheckAndUpdateGFWList(downloadLink)
	if errors.Is(err, dat.ErrGFWListUpToDate) {
		if saveErr := configure.SetGFWListCustomLink(downloadLink); saveErr != nil {
			common.ResponseError(ctx, logError(saveErr))
			return
		}
		// Nothing to download is a result, not a failure.
		common.ResponseSuccess(ctx, gin.H{
			"localGFWListVersion": localGFWListVersion,
			"alreadyUpToDate":     true,
			"downloadLink":        downloadLink,
		})
		return
	}
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	if saveErr := configure.SetGFWListCustomLink(downloadLink); saveErr != nil {
		common.ResponseError(ctx, logError(saveErr))
		return
	}
	common.ResponseSuccess(ctx, gin.H{
		"localGFWListVersion": localGFWListVersion,
		"alreadyUpToDate":     false,
		"downloadLink":        downloadLink,
	})
}

func DeleteGFWList(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	err := dat.DeleteGFWList()
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, gin.H{})
}
