package dat

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"github.com/v2rayA/v2rayA/common/files"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"google.golang.org/protobuf/proto"
)

const (
	GeoAssetGeoIP   = "geoip"
	GeoAssetGeoSite = "geosite"
)

const (
	defaultGeoIPURL    = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
	defaultGeoIPShaURL = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat.sha256sum"

	defaultGeoSiteURL    = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
	defaultGeoSiteShaURL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat.sha256sum"
)

var (
	geoAssetMu        sync.Mutex
	isCoreRunningHook = func() bool { return v2ray.ProcessManager.Running() }
	reloadCoreHook    = func() error { return v2ray.UpdateV2RayConfig() }
)

func GeoAssetFilename(kind string) (string, error) {
	switch kind {
	case GeoAssetGeoIP:
		return "geoip.dat", nil
	case GeoAssetGeoSite:
		return "geosite.dat", nil
	default:
		return "", fmt.Errorf("unknown geo asset %q", kind)
	}
}

func GeoAssetModTime(kind string) (time.Time, error) {
	switch kind {
	case GeoAssetGeoIP:
		return asset.GetGeoIPModTime()
	case GeoAssetGeoSite:
		return asset.GetGeoSiteModTime()
	default:
		return time.Time{}, fmt.Errorf("unknown geo asset %q", kind)
	}
}

func validateGeoIPFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var list routercommon.GeoIPList
	if err := proto.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("downloaded geoip.dat is not a valid GeoIP database: %w", err)
	}
	if len(list.Entry) == 0 {
		return fmt.Errorf("downloaded geoip.dat contains no GeoIP entries")
	}
	validCIDRs := 0
	for _, entry := range list.Entry {
		for _, cidr := range entry.GetCidr() {
			ipLen := len(cidr.GetIp())
			switch ipLen {
			case 4:
				if cidr.GetPrefix() > 32 {
					return fmt.Errorf("downloaded geoip.dat has invalid IPv4 prefix /%d", cidr.GetPrefix())
				}
			case 16:
				if cidr.GetPrefix() > 128 {
					return fmt.Errorf("downloaded geoip.dat has invalid IPv6 prefix /%d", cidr.GetPrefix())
				}
			default:
				return fmt.Errorf("downloaded geoip.dat has invalid IP length %d", ipLen)
			}
			validCIDRs++
		}
	}
	if validCIDRs == 0 {
		return fmt.Errorf("downloaded geoip.dat contains no CIDR entries")
	}
	return nil
}

func validateGeoSiteFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var sites routercommon.GeoSiteList
	if err := proto.Unmarshal(data, &sites); err != nil {
		return fmt.Errorf("downloaded geosite.dat is not a valid GeoSite database: %w", err)
	}
	if len(sites.Entry) == 0 {
		return fmt.Errorf("downloaded geosite.dat contains no GeoSite entries")
	}
	validDomains := 0
	for _, entry := range sites.Entry {
		for _, d := range entry.GetDomain() {
			if d.GetValue() != "" {
				validDomains++
				break
			}
		}
		if validDomains > 0 {
			break
		}
	}
	if validDomains == 0 {
		return fmt.Errorf("downloaded geosite.dat contains no domain entries")
	}
	return nil
}

func validateGeoAssetFile(kind, path string) error {
	switch kind {
	case GeoAssetGeoIP:
		return validateGeoIPFile(path)
	case GeoAssetGeoSite:
		return validateGeoSiteFile(path)
	default:
		return fmt.Errorf("unknown geo asset %q", kind)
	}
}

func downloadDefaultGeoAsset(kind, dest string) error {
	var fileURL, shaURL, label string
	switch kind {
	case GeoAssetGeoIP:
		fileURL, shaURL, label = defaultGeoIPURL, defaultGeoIPShaURL, "GeoIP"
	case GeoAssetGeoSite:
		fileURL, shaURL, label = defaultGeoSiteURL, defaultGeoSiteShaURL, "GeoSite"
	default:
		return fmt.Errorf("unknown geo asset %q", kind)
	}
	if err := asset.Download(fileURL, dest); err != nil {
		return err
	}
	shaText, err := httpGet(shaURL)
	if err != nil {
		return fmt.Errorf("%w for %s: %w", FailCheckSha, label, err)
	}
	var expected string
	if fields := strings.Fields(shaText); len(fields) != 0 {
		expected = fields[0]
	}
	if expected == "" {
		return fmt.Errorf("%w for %s: empty checksum", FailCheckSha, label)
	}
	if ok, actual := checkSha256(dest, expected); !ok {
		return fmt.Errorf("%w for %s (expected %s, got %s); try again", DamagedFile, label, expected, actual)
	}
	return nil
}

type assetBackup struct {
	target     string
	bakPath    string
	hadRegular bool
	hadSymlink bool
	linkTarget string
}

func backupAssetTarget(target string) (*assetBackup, error) {
	b := &assetBackup{
		target:  target,
		bakPath: target + ".bak",
	}
	_ = os.Remove(b.bakPath)
	fi, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return b, nil
		}
		return nil, err
	}
	if fi.Mode().IsRegular() {
		b.hadRegular = true
		if err := os.Link(target, b.bakPath); err != nil {
			if err := os.Rename(target, b.bakPath); err != nil {
				return nil, err
			}
		}
		return b, nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		linkTarget, err := os.Readlink(target)
		if err != nil {
			return nil, err
		}
		b.hadSymlink = true
		b.linkTarget = linkTarget
	}
	return b, nil
}

func (b *assetBackup) restore(filename string) {
	switch {
	case b.hadRegular:
		_ = os.Rename(b.bakPath, b.target)
		asset.RefreshRuntimeAsset(filename)
	case b.hadSymlink:
		_ = os.Remove(b.target)
		_ = os.Symlink(b.linkTarget, b.target)
		// Only refresh the runtime symlink when it lives in a different
		// directory from b.target so the exact restored link target is kept.
		if os.Getenv("XRAY_LOCATION_ASSET") == "" && asset.GetV2rayLocationAssetOverride() != filepath.Dir(b.target) {
			asset.RefreshRuntimeAsset(filename)
		}
	default:
		_ = os.Remove(b.target)
		asset.RefreshRuntimeAsset(filename)
	}
}

func (b *assetBackup) cleanup() {
	_ = os.Remove(b.bakPath)
}

// UpdateGeoAsset downloads, validates, and atomically installs geoip.dat or
// geosite.dat into the persistent asset location. If download, validation, or
// reloading the running core fails, the previous working file (or image
// built-in copy) is kept or restored automatically.
func UpdateGeoAsset(kind, customLink string) (localVersion string, err error) {
	filename, err := GeoAssetFilename(kind)
	if err != nil {
		return "", err
	}
	customLink = strings.TrimSpace(customLink)

	geoAssetMu.Lock()
	defer geoAssetMu.Unlock()

	target, err := asset.GetV2rayAssetWritePath(filename)
	if err != nil {
		return "", err
	}
	tmpPath := target + ".new"
	defer os.Remove(tmpPath)

	if customLink != "" {
		err = asset.Download(customLink, tmpPath)
	} else {
		err = downloadDefaultGeoAsset(kind, tmpPath)
	}
	if err != nil {
		log.Warn("UpdateGeoAsset(%s): %v", filename, err)
		return "", err
	}

	if err := validateGeoAssetFile(kind, tmpPath); err != nil {
		log.Warn("UpdateGeoAsset(%s): %v", filename, err)
		return "", err
	}

	modTime, err := files.GetFileModTime(tmpPath)
	if err != nil {
		return "", err
	}
	localVersion = modTime.Local().Format("2006-01-02")

	backup, err := backupAssetTarget(target)
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		backup.restore(filename)
		return "", err
	}
	asset.RefreshRuntimeAsset(filename)

	if isCoreRunningHook() {
		if reloadErr := reloadCoreHook(); reloadErr != nil {
			backup.restore(filename)
			if restoreErr := reloadCoreHook(); restoreErr != nil {
				log.Warn("UpdateGeoAsset(%s): reload failed (%v) and restoring core failed (%v)", filename, reloadErr, restoreErr)
				return "", fmt.Errorf("updated %s failed to load (%v); previous file was restored but core reload failed (%v)", filename, reloadErr, restoreErr)
			}
			log.Warn("UpdateGeoAsset(%s): reload failed (%v); restored previous working file", filename, reloadErr)
			return "", fmt.Errorf("updated %s failed to load (%v); previous working file has been restored", filename, reloadErr)
		}
	}
	backup.cleanup()

	source := customLink
	if source == "" {
		source = "default GitHub"
	}
	log.Info("UpdateGeoAsset[%s]: %s -> SUCCESS", filename, source)
	return localVersion, nil
}

// ResetGeoAsset removes a persisted downloaded copy of geoip.dat or
// geosite.dat so v2rayA falls back to the image/system built-in copy. It
// refuses to delete the only remaining copy so the core cannot become unusable.
func ResetGeoAsset(kind string) (localVersion string, err error) {
	filename, err := GeoAssetFilename(kind)
	if err != nil {
		return "", err
	}

	geoAssetMu.Lock()
	defer geoAssetMu.Unlock()

	if !asset.HasPersistedAsset(filename) {
		if t, modErr := GeoAssetModTime(kind); modErr == nil {
			localVersion = t.Local().Format("2006-01-02")
		}
		return localVersion, nil
	}
	if !asset.HasBuiltinAsset(filename) {
		return "", fmt.Errorf("cannot remove %s because no built-in fallback copy exists", filename)
	}

	target := asset.V2rayAssetWritePath(filename)
	backup, err := backupAssetTarget(target)
	if err != nil {
		return "", err
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		backup.restore(filename)
		return "", err
	}
	asset.RefreshRuntimeAsset(filename)

	if isCoreRunningHook() {
		if reloadErr := reloadCoreHook(); reloadErr != nil {
			backup.restore(filename)
			_ = reloadCoreHook()
			return "", fmt.Errorf("built-in %s failed to load (%v); restored previous file", filename, reloadErr)
		}
	}
	backup.cleanup()

	if t, modErr := GeoAssetModTime(kind); modErr == nil {
		localVersion = t.Local().Format("2006-01-02")
	}
	return localVersion, nil
}
