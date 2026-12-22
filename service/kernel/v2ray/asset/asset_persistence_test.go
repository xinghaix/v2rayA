package asset

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func TestAssetHelpersRejectInvalidFilenames(t *testing.T) {
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() { conf.SetConfig(prev) })

	cfgDir := t.TempDir()
	cfg := prev
	cfg.Config = cfgDir
	conf.SetConfig(cfg)
	t.Setenv("XRAY_LOCATION_ASSET", "")

	for _, name := range []string{"", ".", "..", "../escape.dat", "sub/geoip.dat"} {
		if got, err := GetV2rayLocationAsset(name); err == nil {
			t.Errorf("GetV2rayLocationAsset(%q) = %q, nil; want error", name, got)
		}
		if got := V2rayAssetWritePath(name); got != "" {
			t.Errorf("V2rayAssetWritePath(%q) = %q; want empty", name, got)
		}
		if got, err := GetV2rayAssetWritePath(name); err == nil {
			t.Errorf("GetV2rayAssetWritePath(%q) = %q, nil; want error", name, got)
		}
	}
}

func TestRefreshRuntimeAssetStableUnderConcurrency(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink behavior")
	}
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() { conf.SetConfig(prev) })

	cfgDir := t.TempDir()
	runtimeDir := t.TempDir()
	cfg := prev
	cfg.Config = cfgDir
	cfg.V2rayAssetsDirectory = runtimeDir
	conf.SetConfig(cfg)
	t.Setenv("XRAY_LOCATION_ASSET", "")
	t.Setenv("V2RAY_LOCATION_ASSET", "")

	source := filepath.Join(cfgDir, "geoip.dat")
	if err := os.WriteFile(source, []byte("persisted"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(runtimeDir, "geoip.dat")
	if _, err := linkAsset(source, link); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 32 {
				RefreshRuntimeAsset("geoip.dat")
			}
		})
		wg.Go(func() {
			for range 32 {
				if _, err := linkAsset(source, link); err != nil {
					t.Error(err)
					return
				}
				if _, err := os.Stat(link); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestGetV2rayLocationAssetOverridePrecedence(t *testing.T) {
	prev := *conf.GetEnvironmentConfig()
	t.Cleanup(func() { conf.SetConfig(prev) })

	cfgDir := t.TempDir()
	v2rayDir := t.TempDir()
	xrayDir := t.TempDir()
	flagDir := t.TempDir()

	cfg := prev
	cfg.Config = cfgDir
	cfg.V2rayAssetsDirectory = ""
	conf.SetConfig(cfg)

	t.Setenv("XRAY_LOCATION_ASSET", "")
	t.Setenv("V2RAY_LOCATION_ASSET", v2rayDir)
	if got := GetV2rayLocationAssetOverride(); got != v2rayDir {
		t.Fatalf("V2RAY_LOCATION_ASSET only: got %q, want %q", got, v2rayDir)
	}

	t.Setenv("XRAY_LOCATION_ASSET", xrayDir)
	if got := GetV2rayLocationAssetOverride(); got != xrayDir {
		t.Fatalf("XRAY_LOCATION_ASSET over V2RAY_LOCATION_ASSET: got %q, want %q", got, xrayDir)
	}

	cfg.V2rayAssetsDirectory = flagDir
	conf.SetConfig(cfg)
	if got := GetV2rayLocationAssetOverride(); got != flagDir {
		t.Fatalf("V2rayAssetsDirectory over env vars: got %q, want %q", got, flagDir)
	}
}
