package asset

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/conf"
)

func TestGetV2rayAssetWritePathPrefersXrayEnvThenConfigDir(t *testing.T) {
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() { conf.SetConfig(prev) })

	cfgDir := t.TempDir()
	cfg := prev
	cfg.Config = cfgDir
	conf.SetConfig(cfg)

	t.Setenv("XRAY_LOCATION_ASSET", "")
	got, err := GetV2rayAssetWritePath("LoyalsoldierSite.dat")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cfgDir, "LoyalsoldierSite.dat")
	if got != want {
		t.Fatalf("without env: got %q, want %q", got, want)
	}

	customDir := filepath.Join(t.TempDir(), "assets")
	t.Setenv("XRAY_LOCATION_ASSET", customDir)
	got, err = GetV2rayAssetWritePath("LoyalsoldierSite.dat")
	if err != nil {
		t.Fatal(err)
	}
	want = filepath.Join(customDir, "LoyalsoldierSite.dat")
	if got != want {
		t.Fatalf("with XRAY_LOCATION_ASSET: got %q, want %q", got, want)
	}
	if fi, err := os.Stat(customDir); err != nil || !fi.IsDir() {
		t.Fatalf("expected customDir to be created: %v", err)
	}
}

func TestGetV2rayLocationAssetPrefersRegularFileInConfigDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink behavior")
	}
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() { conf.SetConfig(prev) })

	cfgDir := t.TempDir()
	cfg := prev
	cfg.Config = cfgDir
	cfg.V2rayAssetsDirectory = ""
	conf.SetConfig(cfg)

	t.Setenv("XRAY_LOCATION_ASSET", "")
	t.Setenv("V2RAY_LOCATION_ASSET", "")

	persisted := filepath.Join(cfgDir, "LoyalsoldierSite.dat")
	if err := os.WriteFile(persisted, []byte("persisted"), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := GetV2rayLocationAsset("LoyalsoldierSite.dat")
	if err != nil {
		t.Fatal(err)
	}
	if got != persisted {
		t.Fatalf("GetV2rayLocationAsset = %q, want %q", got, persisted)
	}
}

func TestDownloadAppliesValidLastModified(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "LoyalsoldierSite.dat")
	wantTime := time.Date(2026, time.May, 10, 8, 30, 0, 0, time.UTC)
	client := &http.Client{Transport: assetTransport(func(*http.Request) (*http.Response, error) {
		h := make(http.Header)
		h.Set("Last-Modified", wantTime.Format(http.TimeFormat))
		return &http.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Header:     h,
			Body:       io.NopCloser(strings.NewReader("payload")),
		}, nil
	})}

	if err := download(client, "https://example.test/geosite.dat", target); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().UTC().Equal(wantTime) {
		t.Fatalf("mtime = %v, want %v", fi.ModTime().UTC(), wantTime)
	}
}
