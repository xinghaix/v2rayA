package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// geositeResolver implements dns.GeositeResolver using xray-core's geodata.
// It loads geosite.dat from the standard asset directory and expands tags
// (e.g. "cn") into domain/suffix patterns.
//
// The geosite.dat file uses a custom format: varint-length-delimited GeoSite
// protobuf messages concatenated together (NOT a single GeoSiteList message).
// This function correctly parses that format.
func geositeResolver(tag string) (domains, suffixes []string) {
	// Determine geosite.dat location from environment.
	assetDir := os.Getenv("XRAY_LOCATION_ASSET")
	if assetDir == "" {
		assetDir = os.Getenv("V2RAY_LOCATION_ASSET")
	}
	if assetDir == "" {
		log.Printf("[dns] geosite: XRAY_LOCATION_ASSET not set, skipping geosite expansion")
		return nil, nil
	}

	geositePath := filepath.Join(assetDir, "geosite.dat")
	geosite, err := loadGeositeTag(geositePath, tag)
	if err != nil {
		log.Printf("[dns] geosite: cannot load tag %q from %s: %v", tag, geositePath, err)
		return nil, nil
	}

	for _, domain := range geosite {
		switch domain.Type {
		case geodata.Domain_Domain:
			// Domain match: treat as suffix match (covers subdomains).
			suffixes = append(suffixes, domain.Value)
		case geodata.Domain_Full:
			// Full match: exact domain only.
			domains = append(domains, domain.Value)
		case geodata.Domain_Regex:
			// Regex: prefix with regexp: so BuildMatchers compiles it as a regex.
			domains = append(domains, "regexp:"+domain.Value)
		case geodata.Domain_Substr:
			// Substring: cannot be directly used as domain matcher; skip.
		}
	}

	if len(domains) > 0 || len(suffixes) > 0 {
		log.Printf("[dns] geosite: expanded %s → %d domains, %d suffixes", tag, len(domains), len(suffixes))
	}
	return domains, suffixes
}

// geositeCache caches parsed GeoSite entries during startup rule compilation so
// repeated references to the same tag do not re-read geosite.dat.
var geositeCache struct {
	mu   sync.RWMutex
	data map[string][]*geodata.Domain // key: "filePath:UPPER_TAG"
}

func init() {
	geositeCache.data = make(map[string][]*geodata.Domain)
}

func clearGeositeCache() {
	geositeCache.mu.Lock()
	geositeCache.data = make(map[string][]*geodata.Domain)
	geositeCache.mu.Unlock()
}

// matchGeoSiteCode inspects GeoSite field 1 (country_code) using protowire
// without unmarshaling the repeated Domain entries of non-matching tags.
func matchGeoSiteCode(body []byte, want string) bool {
	rem := body
	for len(rem) > 0 {
		num, typ, n := protowire.ConsumeTag(rem)
		if n < 0 {
			return false
		}
		rem = rem[n:]
		if num == 1 && typ == protowire.BytesType {
			code, m := protowire.ConsumeBytes(rem)
			if m < 0 {
				return false
			}
			return strings.EqualFold(string(code), want)
		}
		m := protowire.ConsumeFieldValue(num, typ, rem)
		if m < 0 {
			return false
		}
		rem = rem[m:]
	}
	return false
}

// loadGeositeTag reads geosite.dat and extracts the domains for a specific tag.
func loadGeositeTag(filePath, tag string) ([]*geodata.Domain, error) {
	tagUpper := strings.ToUpper(tag)
	cacheKey := filePath + ":" + tagUpper
	geositeCache.mu.RLock()
	if cached, ok := geositeCache.data[cacheKey]; ok {
		geositeCache.mu.RUnlock()
		return cached, nil
	}
	geositeCache.mu.RUnlock()

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", filePath, err)
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	var scratch []byte

	for {
		tagByte, err := br.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read frame tag: %w", err)
		}
		if tagByte != 0x0a {
			continue
		}

		bodyLen, err := binary.ReadUvarint(br)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("read frame length: %w", err)
		}

		if uint64(cap(scratch)) < bodyLen {
			scratch = make([]byte, bodyLen)
		} else {
			scratch = scratch[:bodyLen]
		}
		if _, err := io.ReadFull(br, scratch); err != nil {
			return nil, fmt.Errorf("read frame body: %w", err)
		}

		if !matchGeoSiteCode(scratch, tagUpper) {
			continue
		}

		var site geodata.GeoSite
		if err := proto.Unmarshal(scratch, &site); err != nil {
			continue
		}

		domains := site.Domain
		geositeCache.mu.Lock()
		geositeCache.data[cacheKey] = domains
		geositeCache.mu.Unlock()
		return domains, nil
	}

	geositeCache.mu.Lock()
	geositeCache.data[cacheKey] = nil
	geositeCache.mu.Unlock()

	return nil, fmt.Errorf("tag %q not found in %s", tag, filePath)
}
