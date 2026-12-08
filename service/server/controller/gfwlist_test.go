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

func TestGFWListCustomLinkSaveOnlyAndUpdate(t *testing.T) {
	prevLink := configure.GetGFWListCustomLink()
	t.Cleanup(func() { _ = configure.SetGFWListCustomLink(prevLink) })
	_ = configure.SetGFWListCustomLink("")

	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)

	callGet := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/gfwList", nil)
		GetGFWList(ctx)
		if code, _ := codeOf(t, rec); code != common.SUCCESS {
			t.Fatalf("GET /gfwList failed: %s", rec.Body.String())
		}
		var resp struct {
			Data struct {
				DownloadLink string `json:"downloadLink"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Data.DownloadLink
	}

	callPut := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPut, "/gfwList", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		PutGFWList(ctx)
		return rec
	}

	// Reject invalid URLs.
	rec := callPut(`{"downloadLink":"ftp://example.com/geosite.dat","saveOnly":true}`)
	if code, _ := codeOf(t, rec); code == common.SUCCESS {
		t.Fatalf("expected invalid URL rejected, got %s", rec.Body.String())
	}

	// SaveOnly persists the custom link without downloading anything.
	mirror := "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
	rec = callPut(`{"downloadLink":"  ` + mirror + `  ","saveOnly":true}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("saveOnly failed: %s", rec.Body.String())
	}
	if got := callGet(); got != mirror {
		t.Fatalf("GET /gfwList = %q, want %q", got, mirror)
	}
	if _, err := os.Stat(filepath.Join(assetDir, "LoyalsoldierSite.dat")); !os.IsNotExist(err) {
		t.Fatalf("saveOnly should not have downloaded a file, stat err=%v", err)
	}

	// A failed download must not overwrite the previously saved valid link.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	t.Cleanup(badSrv.Close)
	rec = callPut(`{"downloadLink":"` + badSrv.URL + `/geosite.dat"}`)
	if code, _ := codeOf(t, rec); code == common.SUCCESS {
		t.Fatalf("expected 404 update to fail, got %s", rec.Body.String())
	}
	if got := callGet(); got != mirror {
		t.Fatalf("failed download overwrote saved link: got %q, want %q", got, mirror)
	}

	// A successful custom update installs the file and persists the new link.
	payload, err := proto.Marshal(&routercommon.GeoSiteList{
		Entry: []*routercommon.GeoSite{
			{
				CountryCode: "GFW",
				Domain:      []*routercommon.Domain{{Type: routercommon.Domain_RootDomain, Value: "example.com"}},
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

	goodURL := goodSrv.URL + "/geosite.dat"
	rec = callPut(`{"downloadLink":"` + goodURL + `"}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("valid custom update failed: %s", rec.Body.String())
	}
	if got := callGet(); got != goodURL {
		t.Fatalf("GET /gfwList after update = %q, want %q", got, goodURL)
	}
	if _, err := os.Stat(filepath.Join(assetDir, "LoyalsoldierSite.dat")); err != nil {
		t.Fatalf("expected LoyalsoldierSite.dat installed: %v", err)
	}

	// Clearing the link via saveOnly resets back to default.
	rec = callPut(`{"downloadLink":"","saveOnly":true}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("clear via saveOnly failed: %s", rec.Body.String())
	}
	if got := callGet(); got != "" {
		t.Fatalf("GET /gfwList after clear = %q, want empty", got)
	}
}
