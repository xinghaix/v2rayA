package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"google.golang.org/protobuf/proto"
)

func TestGeoAssetsEndpointsSaveUpdateAndPreserveOnError(t *testing.T) {
	prev := configure.GetGeoAssetsConfig()
	t.Cleanup(func() { _ = configure.SetGeoAssetsConfig(prev) })
	_ = configure.SetGeoAssetsConfig(configure.GeoAssetsConfig{})

	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)

	callGet := func() map[string]geoAssetStatus {
		t.Helper()
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/geoAssets", nil)
		GetGeoAssets(ctx)
		if code, _ := codeOf(t, rec); code != common.SUCCESS {
			t.Fatalf("GET /geoAssets failed: %s", rec.Body.String())
		}
		var resp struct {
			Data map[string]geoAssetStatus `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Data
	}

	callPut := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPut, "/geoAssets", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		PutGeoAsset(ctx)
		return rec
	}

	// Reject unknown asset and invalid interval.
	if code, _ := codeOf(t, callPut(`{"asset":"unknown","saveOnly":true}`)); code == common.SUCCESS {
		t.Fatal("expected unknown asset rejected")
	}
	if code, _ := codeOf(t, callPut(`{"asset":"geoip","autoUpdate":"auto_update_at_intervals","intervalHours":0,"saveOnly":true}`)); code == common.SUCCESS {
		t.Fatal("expected 0 interval rejected")
	}

	// SaveOnly persists URL and auto-update settings without downloading.
	mirror := "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"
	rec := callPut(`{"asset":"geoip","url":"` + mirror + `","autoUpdate":"auto_update_at_intervals","intervalHours":12,"saveOnly":true}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("saveOnly failed: %s", rec.Body.String())
	}
	got := callGet()
	if got["geoip"].URL != mirror || got["geoip"].AutoUpdate != configure.GeoAssetAutoUpdateAtIntervals || got["geoip"].IntervalHours != 12 {
		t.Fatalf("unexpected geoip status after saveOnly: %+v", got["geoip"])
	}

	// Failed download keeps saved config intact.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(badSrv.Close)
	rec = callPut(`{"asset":"geoip","url":"` + badSrv.URL + `/geoip.dat","autoUpdate":"auto_update","intervalHours":24}`)
	if code, _ := codeOf(t, rec); code == common.SUCCESS {
		t.Fatalf("expected 500 download to fail, got %s", rec.Body.String())
	}
	got = callGet()
	if got["geoip"].URL != mirror || got["geoip"].AutoUpdate != configure.GeoAssetAutoUpdateAtIntervals {
		t.Fatalf("failed download overwrote saved config: %+v", got["geoip"])
	}

	// Successful custom GeoIP download installs geoip.dat and persists settings.
	payload, err := proto.Marshal(&routercommon.GeoIPList{
		Entry: []*routercommon.GeoIP{
			{
				CountryCode: "CN",
				Cidr:        []*routercommon.CIDR{{Ip: []byte{1, 2, 3, 0}, Prefix: 24}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	t.Cleanup(goodSrv.Close)

	goodURL := goodSrv.URL + "/geoip.dat"
	rec = callPut(`{"asset":"geoip","url":"` + goodURL + `","autoUpdate":"auto_update","intervalHours":24}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("valid geoip update failed: %s", rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(assetDir, "geoip.dat")); err != nil {
		t.Fatalf("expected geoip.dat written: %v", err)
	}
	got = callGet()
	if got["geoip"].URL != goodURL || !got["geoip"].CustomInstalled {
		t.Fatalf("unexpected geoip status after update: %+v", got["geoip"])
	}
}
