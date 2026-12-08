package dat

import (
	"bytes"
	"errors"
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

func sampleGeoIPBytes(t *testing.T, code string, ip []byte, prefix uint32) []byte {
	t.Helper()
	b, err := proto.Marshal(&routercommon.GeoIPList{
		Entry: []*routercommon.GeoIP{
			{
				CountryCode: code,
				Cidr: []*routercommon.CIDR{
					{Ip: ip, Prefix: prefix},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func stubCoreHooks(t *testing.T, running bool, reload func() error) {
	t.Helper()
	oldRunning, oldReload := isCoreRunningHook, reloadCoreHook
	isCoreRunningHook = func() bool { return running }
	reloadCoreHook = reload
	t.Cleanup(func() {
		isCoreRunningHook = oldRunning
		reloadCoreHook = oldReload
	})
}

func TestUpdateGeoAssetValidatesTypeAndPreservesExistingOnFailure(t *testing.T) {
	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)
	stubCoreHooks(t, false, func() error { return nil })

	goodGeoIP := sampleGeoIPBytes(t, "CN", []byte{1, 2, 3, 0}, 24)
	goodGeoSite := sampleGeoSiteBytes(t, "CN")

	geoipPath := filepath.Join(assetDir, "geoip.dat")
	geositePath := filepath.Join(assetDir, "geosite.dat")
	if err := os.WriteFile(geoipPath, goodGeoIP, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geositePath, goodGeoSite, 0644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geosite.dat":
			_, _ = w.Write(goodGeoSite)
		case "/geoip.dat":
			_, _ = w.Write(goodGeoIP)
		case "/corrupt":
			_, _ = w.Write([]byte("<html>error</html>"))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	// Passing geosite.dat bytes to geoip must be rejected.
	if _, err := UpdateGeoAsset(GeoAssetGeoIP, srv.URL+"/geosite.dat"); err == nil {
		t.Fatal("geosite payload accepted as geoip.dat")
	}
	// Passing geoip.dat bytes to geosite must be rejected.
	if _, err := UpdateGeoAsset(GeoAssetGeoSite, srv.URL+"/geoip.dat"); err == nil {
		t.Fatal("geoip payload accepted as geosite.dat")
	}
	// Corrupt body and 404 must be rejected.
	if _, err := UpdateGeoAsset(GeoAssetGeoIP, srv.URL+"/corrupt"); err == nil {
		t.Fatal("corrupt payload accepted as geoip.dat")
	}
	if _, err := UpdateGeoAsset(GeoAssetGeoSite, srv.URL+"/missing"); err == nil {
		t.Fatal("404 accepted as geosite.dat")
	}

	// Existing working files must remain completely unchanged.
	if got, err := os.ReadFile(geoipPath); err != nil || !bytes.Equal(got, goodGeoIP) {
		t.Fatalf("geoip.dat was altered after failed updates: err=%v", err)
	}
	if got, err := os.ReadFile(geositePath); err != nil || !bytes.Equal(got, goodGeoSite) {
		t.Fatalf("geosite.dat was altered after failed updates: err=%v", err)
	}
}

func TestUpdateGeoAssetRollsBackRegularFileWhenCoreReloadFails(t *testing.T) {
	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)

	oldBytes := sampleGeoIPBytes(t, "CN", []byte{1, 1, 1, 0}, 24)
	newBytes := sampleGeoIPBytes(t, "US", []byte{8, 8, 8, 0}, 24)

	target := filepath.Join(assetDir, "geoip.dat")
	if err := os.WriteFile(target, oldBytes, 0644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBytes)
	}))
	t.Cleanup(srv.Close)

	reloads := 0
	stubCoreHooks(t, true, func() error {
		reloads++
		if reloads == 1 {
			// Verify the new file was in place when the core tried to reload.
			got, _ := os.ReadFile(target)
			if !bytes.Equal(got, newBytes) {
				t.Errorf("core did not see new geoip.dat during first reload")
			}
			return errors.New("illegal ip rule: missing geoip:cn")
		}
		// Second reload must see the restored working file.
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, oldBytes) {
			t.Errorf("core did not see restored geoip.dat during rollback reload")
		}
		return nil
	})

	if _, err := UpdateGeoAsset(GeoAssetGeoIP, srv.URL+"/geoip.dat"); err == nil {
		t.Fatal("expected error when core reload fails")
	}
	if reloads != 2 {
		t.Fatalf("reload calls = %d, want 2 (attempt + rollback)", reloads)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, oldBytes) {
		t.Fatalf("target was not rolled back to previous file: err=%v", err)
	}
	if _, err := os.Stat(target + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup file left behind after rollback: %v", err)
	}
}

func TestUpdateGeoAssetRollsBackSymlinkToBuiltinWhenCoreReloadFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink behavior")
	}
	builtinDir := t.TempDir()
	builtinFile := filepath.Join(builtinDir, "geosite.dat")
	builtinBytes := sampleGeoSiteBytes(t, "CN")
	if err := os.WriteFile(builtinFile, builtinBytes, 0644); err != nil {
		t.Fatal(err)
	}

	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)
	target := filepath.Join(assetDir, "geosite.dat")
	if err := os.Symlink(builtinFile, target); err != nil {
		t.Fatal(err)
	}

	newBytes := sampleGeoSiteBytes(t, "CUSTOM")
	wantTime := time.Date(2026, time.July, 20, 10, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", wantTime.Format(http.TimeFormat))
		_, _ = w.Write(newBytes)
	}))
	t.Cleanup(srv.Close)

	reloads := 0
	stubCoreHooks(t, true, func() error {
		reloads++
		if reloads == 1 {
			return errors.New("missing geosite:cn")
		}
		return nil
	})

	if _, err := UpdateGeoAsset(GeoAssetGeoSite, srv.URL+"/geosite.dat"); err == nil {
		t.Fatal("expected rollback error")
	}
	fi, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink to built-in file restored, got mode %v", fi.Mode())
	}
	linkTarget, err := os.Readlink(target)
	if err != nil || linkTarget != builtinFile {
		t.Fatalf("symlink target = %q, %v; want %q", linkTarget, err, builtinFile)
	}
	if got, err := os.ReadFile(builtinFile); err != nil || !bytes.Equal(got, builtinBytes) {
		t.Fatalf("built-in file was altered: err=%v", err)
	}

	// Succeeding reload installs regular file and keeps built-in untouched.
	stubCoreHooks(t, true, func() error { return nil })
	ver, err := UpdateGeoAsset(GeoAssetGeoSite, srv.URL+"/geosite.dat")
	if err != nil {
		t.Fatalf("successful update failed: %v", err)
	}
	if wantVer := wantTime.Local().Format("2006-01-02"); ver != wantVer {
		t.Fatalf("version = %q, want %q", ver, wantVer)
	}
	fi, err = os.Lstat(target)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("expected persisted regular file after update, err=%v", err)
	}
	if got, err := os.ReadFile(builtinFile); err != nil || !bytes.Equal(got, builtinBytes) {
		t.Fatalf("built-in file was modified by update: err=%v", err)
	}
}

func TestResetGeoAssetRefusesWhenNoBuiltinFallbackExists(t *testing.T) {
	assetDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_DATA_DIRS", t.TempDir())
	stubCoreHooks(t, false, func() error { return nil })

	// Skip if the host machine happens to have /usr/share/v2raya/geoip.dat.
	if _, err := os.Stat("/usr/share/v2raya/geoip.dat"); err == nil {
		t.Skip("host has /usr/share/v2raya/geoip.dat")
	}
	if _, err := os.Stat("/usr/local/share/v2raya/geoip.dat"); err == nil {
		t.Skip("host has /usr/local/share/v2raya/geoip.dat")
	}

	target := filepath.Join(assetDir, "geoip.dat")
	wantBytes := sampleGeoIPBytes(t, "CN", []byte{1, 2, 3, 0}, 24)
	if err := os.WriteFile(target, wantBytes, 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := ResetGeoAsset(GeoAssetGeoIP); err == nil {
		t.Fatal("expected ResetGeoAsset to refuse deleting the only copy")
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, wantBytes) {
		t.Fatalf("only copy of geoip.dat was not preserved: err=%v", err)
	}
}
