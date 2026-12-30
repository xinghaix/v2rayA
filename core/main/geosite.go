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

	"github.com/v2rayA/v2raya-core/dns"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
)

// geositeExternalMatcher delegates geosite: and ext: expressions to xray-core's
// geodata.DomainReg so the DNS router shares the exact same MphValueMatcher
// instances already compiled by xray's routing engine (zero duplicate memory
// residency and full Domain_Substr / @attr parity).
func geositeExternalMatcher(expr string) (func(normDomain string) bool, bool) {
	if os.Getenv("XRAY_LOCATION_ASSET") == "" && os.Getenv("V2RAY_LOCATION_ASSET") != "" {
		// xray-core's platform.GetAssetLocation only reads XRAY_LOCATION_ASSET;
		// let the legacy stream resolver handle V2RAY_LOCATION_ASSET-only setups.
		return nil, false
	}
	parsed, err := geodata.ParseDomainRule(expr, geodata.Domain_Domain)
	if err != nil {
		log.Printf("[dns] geosite: cannot parse/load %q: %v", expr, err)
		return nil, true
	}
	matcher, err := geodata.DomainReg.BuildDomainMatcher([]*geodata.DomainRule{parsed})
	if err != nil {
		log.Printf("[dns] geosite: cannot build matcher for %q: %v", expr, err)
		return nil, true
	}
	return matcher.MatchAny, true
}

// geositeResolver implements dns.GeositeResolver by collecting streamed entries.
func geositeResolver(tag string) (domains, suffixes []string) {
	geositeStreamResolver(tag, func(kind dns.GeositeEntryKind, value []byte) {
		switch kind {
		case dns.GeositeEntrySuffix:
			suffixes = append(suffixes, string(value))
		case dns.GeositeEntryExact:
			domains = append(domains, string(value))
		case dns.GeositeEntryRegex:
			domains = append(domains, "regexp:"+string(value))
		case dns.GeositeEntryKeyword:
			domains = append(domains, "keyword:"+string(value))
		}
	})
	return domains, suffixes
}

// geositeStreamResolver streams domain entries for tag directly from the raw
// GeoSite protobuf frame without materializing []*geodata.Domain or []string.
func geositeStreamResolver(tag string, visit func(kind dns.GeositeEntryKind, value []byte)) bool {
	assetDir := os.Getenv("XRAY_LOCATION_ASSET")
	if assetDir == "" {
		assetDir = os.Getenv("V2RAY_LOCATION_ASSET")
	}
	if assetDir == "" {
		log.Printf("[dns] geosite: XRAY_LOCATION_ASSET not set, skipping geosite expansion")
		return true
	}

	geositePath := filepath.Join(assetDir, "geosite.dat")
	rawSite, err := loadGeositeTagRaw(geositePath, tag)
	if err != nil {
		log.Printf("[dns] geosite: cannot load tag %q from %s: %v", tag, geositePath, err)
		return true
	}

	var exactCount, suffixCount, keywordCount int
	walkGeoSiteDomains(rawSite, func(domType geodata.Domain_Type, value []byte) {
		if len(value) == 0 {
			return
		}
		switch domType {
		case geodata.Domain_Domain:
			suffixCount++
			visit(dns.GeositeEntrySuffix, value)
		case geodata.Domain_Full:
			exactCount++
			visit(dns.GeositeEntryExact, value)
		case geodata.Domain_Regex:
			exactCount++
			visit(dns.GeositeEntryRegex, value)
		case geodata.Domain_Substr:
			keywordCount++
			visit(dns.GeositeEntryKeyword, value)
		}
	})

	if exactCount > 0 || suffixCount > 0 || keywordCount > 0 {
		log.Printf("[dns] geosite: expanded %s → %d domains, %d suffixes, %d keywords", tag, exactCount, suffixCount, keywordCount)
	}
	return true
}

// walkGeoSiteDomains iterates repeated field 2 (Domain) messages inside a raw
// GeoSite protobuf payload, passing zero-copy value slices directly to fn.
func walkGeoSiteDomains(siteBytes []byte, fn func(domType geodata.Domain_Type, value []byte)) {
	rem := siteBytes
	for len(rem) > 0 {
		num, typ, n := protowire.ConsumeTag(rem)
		if n < 0 {
			return
		}
		rem = rem[n:]
		if num == 2 && typ == protowire.BytesType {
			domBytes, m := protowire.ConsumeBytes(rem)
			if m < 0 {
				return
			}
			rem = rem[m:]
			var domType geodata.Domain_Type
			var val []byte
			drem := domBytes
			valid := true
			for len(drem) > 0 {
				dnum, dtyp, dn := protowire.ConsumeTag(drem)
				if dn < 0 {
					valid = false
					break
				}
				drem = drem[dn:]
				switch {
				case dnum == 1 && dtyp == protowire.VarintType:
					v, dm := protowire.ConsumeVarint(drem)
					if dm < 0 {
						valid = false
						break
					}
					domType = geodata.Domain_Type(v)
					drem = drem[dm:]
				case dnum == 2 && dtyp == protowire.BytesType:
					b, dm := protowire.ConsumeBytes(drem)
					if dm < 0 {
						valid = false
						break
					}
					val = b
					drem = drem[dm:]
				default:
					dm := protowire.ConsumeFieldValue(dnum, dtyp, drem)
					if dm < 0 {
						valid = false
						break
					}
					drem = drem[dm:]
				}
			}
			if valid && len(val) > 0 {
				fn(domType, val)
			}
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, rem)
		if m < 0 {
			return
		}
		rem = rem[m:]
	}
}

// geositeCache caches raw matched GeoSite protobuf frames during startup rule
// compilation so repeated references to the same tag do not re-read geosite.dat,
// without retaining hundreds of thousands of pointer-heavy protobuf structs.
var geositeCache struct {
	mu   sync.RWMutex
	data map[string][]byte // key: "filePath:UPPER_TAG"
}

func init() {
	geositeCache.data = make(map[string][]byte)
}

func clearGeositeCache() {
	geositeCache.mu.Lock()
	geositeCache.data = make(map[string][]byte)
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

// loadGeositeTagRaw reads geosite.dat and returns the raw protobuf bytes of the
// matching GeoSite entry.
func loadGeositeTagRaw(filePath, tag string) ([]byte, error) {
	tagUpper := strings.ToUpper(tag)
	cacheKey := filePath + ":" + tagUpper
	geositeCache.mu.RLock()
	if cached, ok := geositeCache.data[cacheKey]; ok {
		geositeCache.mu.RUnlock()
		if cached == nil {
			return nil, fmt.Errorf("tag %q not found in %s", tag, filePath)
		}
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

		raw := make([]byte, len(scratch))
		copy(raw, scratch)
		geositeCache.mu.Lock()
		geositeCache.data[cacheKey] = raw
		geositeCache.mu.Unlock()
		return raw, nil
	}

	geositeCache.mu.Lock()
	geositeCache.data[cacheKey] = nil
	geositeCache.mu.Unlock()

	return nil, fmt.Errorf("tag %q not found in %s", tag, filePath)
}
