package dat

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func sampleGeoSiteBytes(t *testing.T, code string) []byte {
	t.Helper()
	b, err := proto.Marshal(&routercommon.GeoSiteList{
		Entry: []*routercommon.GeoSite{
			{
				CountryCode: code,
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_RootDomain, Value: "example.com"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpdateLocalGFWListByCustomLinkReplacesSymlinkWithoutTouchingFallbackOrGitHub(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink behavior")
	}

	fallbackDir := t.TempDir()
	fallbackFile := filepath.Join(fallbackDir, "LoyalsoldierSite.dat")
	if err := os.WriteFile(fallbackFile, []byte("image-builtin"), 0644); err != nil {
		t.Fatal(err)
	}

	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)
	persistedPath := filepath.Join(assetDir, "LoyalsoldierSite.dat")
	if err := os.Symlink(fallbackFile, persistedPath); err != nil {
		t.Fatal(err)
	}

	payload := sampleGeoSiteBytes(t, "GFW")
	wantTime := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", wantTime.Format(http.TimeFormat))
		_, _ = w.Write(payload)
	}))
	t.Cleanup(srv.Close)

	// Fail immediately if anything tries to contact api.github.com.
	oldTransport := http.DefaultTransport
	http.DefaultTransport = versionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() == "api.github.com" {
			t.Fatalf("unexpected GitHub API request during custom link update: %s", r.URL)
		}
		return oldTransport.RoundTrip(r)
	})
	t.Cleanup(func() { http.DefaultTransport = oldTransport })

	ver, err := UpdateLocalGFWListByCustomLink(srv.URL + "/geosite.dat")
	if err != nil {
		t.Fatalf("UpdateLocalGFWListByCustomLink: %v", err)
	}
	if wantVer := wantTime.Local().Format("2006-01-02"); ver != wantVer {
		t.Fatalf("version = %q, want %q", ver, wantVer)
	}

	fi, err := os.Lstat(persistedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() {
		t.Fatalf("expected persistedPath to be a regular file replacing the symlink, mode=%v", fi.Mode())
	}

	gotFallback, err := os.ReadFile(fallbackFile)
	if err != nil || string(gotFallback) != "image-builtin" {
		t.Fatalf("fallback file was modified: %q, %v", gotFallback, err)
	}

	// Deleting the downloaded GFWList removes the regular file without
	// touching the image fallback.
	if err := DeleteGFWList(); err != nil {
		t.Fatalf("DeleteGFWList: %v", err)
	}
	if _, err := os.Lstat(persistedPath); !os.IsNotExist(err) {
		t.Fatalf("expected persisted file removed, stat err=%v", err)
	}
	if gotFallback, err := os.ReadFile(fallbackFile); err != nil || string(gotFallback) != "image-builtin" {
		t.Fatalf("fallback file lost after DeleteGFWList: %q, %v", gotFallback, err)
	}
}
