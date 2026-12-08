package controller

import (
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset/dat"
)

type geoAssetStatus struct {
	URL             string                           `json:"url"`
	AutoUpdate      configure.GeoAssetAutoUpdateMode `json:"autoUpdate"`
	IntervalHours   int                              `json:"intervalHours"`
	LocalVersion    string                           `json:"localVersion"`
	CustomInstalled bool                             `json:"customInstalled"`
	HasBuiltin      bool                             `json:"hasBuiltin"`
}

func buildGeoAssetStatus(kind string) geoAssetStatus {
	src := configure.GetGeoAssetSource(kind)
	status := geoAssetStatus{
		URL:           src.URL,
		AutoUpdate:    src.AutoUpdate,
		IntervalHours: src.IntervalHours,
	}
	if filename, err := dat.GeoAssetFilename(kind); err == nil {
		status.CustomInstalled = asset.HasPersistedAsset(filename)
		status.HasBuiltin = asset.HasBuiltinAsset(filename)
	}
	if t, err := dat.GeoAssetModTime(kind); err == nil {
		status.LocalVersion = t.Local().Format("2006-01-02")
	}
	return status
}

func GetGeoAssets(ctx *gin.Context) {
	common.ResponseSuccess(ctx, gin.H{
		"geoip":   buildGeoAssetStatus(dat.GeoAssetGeoIP),
		"geosite": buildGeoAssetStatus(dat.GeoAssetGeoSite),
	})
}

func PutGeoAsset(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	var data struct {
		Asset         string                           `json:"asset"`
		URL           string                           `json:"url"`
		AutoUpdate    configure.GeoAssetAutoUpdateMode `json:"autoUpdate"`
		IntervalHours int                              `json:"intervalHours"`
		SaveOnly      bool                             `json:"saveOnly"`
	}
	if err := ctx.ShouldBindJSON(&data); err != nil {
		common.ResponseError(ctx, badRequest("geoAssets", "request body must be a valid geo asset update object"))
		return
	}
	kind := strings.TrimSpace(data.Asset)
	if _, err := dat.GeoAssetFilename(kind); err != nil {
		common.ResponseError(ctx, badRequest("asset", err))
		return
	}
	src := configure.GeoAssetSource{
		URL:           strings.TrimSpace(data.URL),
		AutoUpdate:    data.AutoUpdate,
		IntervalHours: data.IntervalHours,
	}
	if err := configure.ValidateGeoAssetSource(src); err != nil {
		common.ResponseError(ctx, badRequest("geoAssets", err))
		return
	}
	if data.SaveOnly {
		if err := configure.SetGeoAssetSource(kind, src); err != nil {
			common.ResponseError(ctx, logError(err))
			return
		}
		common.ResponseSuccess(ctx, gin.H{
			"asset":  kind,
			"status": buildGeoAssetStatus(kind),
		})
		return
	}
	if _, err := dat.UpdateGeoAsset(kind, src.URL); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	if err := configure.SetGeoAssetSource(kind, src); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, gin.H{
		"asset":  kind,
		"status": buildGeoAssetStatus(kind),
	})
}

func DeleteGeoAsset(ctx *gin.Context) {
	release, ok := beginMutation(ctx)
	if !ok {
		return
	}
	defer release()
	kind := strings.TrimSpace(ctx.Query("asset"))
	if _, err := dat.GeoAssetFilename(kind); err != nil {
		common.ResponseError(ctx, badRequest("asset", err))
		return
	}
	if _, err := dat.ResetGeoAsset(kind); err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	common.ResponseSuccess(ctx, gin.H{
		"asset":  kind,
		"status": buildGeoAssetStatus(kind),
	})
}
