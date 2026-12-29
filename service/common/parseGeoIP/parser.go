package parseGeoIP

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"google.golang.org/protobuf/encoding/protowire"
)

const defaultParserCacheTTL = 60 * time.Second

type parserResult struct {
	ipv4      []string
	ipv6      []string
	expiresAt time.Time
}

type parserCacheKey struct {
	path        string
	size        int64
	modTime     int64
	countryCode string
}

var (
	parserCache      = make(map[parserCacheKey]parserResult)
	parserCacheMu    sync.Mutex
	parserCacheTTL   = defaultParserCacheTTL
	parserCacheNow   = time.Now
	parserCacheTimer *time.Timer
)

func pruneParserCacheLocked(now time.Time) {
	for key, res := range parserCache {
		if !res.expiresAt.IsZero() && !now.Before(res.expiresAt) {
			delete(parserCache, key)
		}
	}
}

func scheduleParserCacheSweepLocked(now time.Time) {
	if parserCacheTimer != nil {
		parserCacheTimer.Stop()
		parserCacheTimer = nil
	}
	var earliest time.Time
	for _, res := range parserCache {
		if res.expiresAt.IsZero() {
			continue
		}
		if earliest.IsZero() || res.expiresAt.Before(earliest) {
			earliest = res.expiresAt
		}
	}
	if earliest.IsZero() {
		return
	}
	delay := earliest.Sub(now)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	parserCacheTimer = time.AfterFunc(delay, sweepExpiredParserCache)
}

func sweepExpiredParserCache() {
	parserCacheMu.Lock()
	defer parserCacheMu.Unlock()
	now := parserCacheNow()
	pruneParserCacheLocked(now)
	scheduleParserCacheSweepLocked(now)
}

func resetParserCache() {
	parserCacheMu.Lock()
	defer parserCacheMu.Unlock()
	if parserCacheTimer != nil {
		parserCacheTimer.Stop()
		parserCacheTimer = nil
	}
	parserCache = make(map[parserCacheKey]parserResult)
}

func Parser(filename string, countryCode string) ([]string, []string, error) {
	realpath, err := asset.GetV2rayLocationAsset(filename)
	if err != nil {
		return nil, nil, err
	}
	// Serialize misses, including stat, so a waiter cannot restore an old generation.
	parserCacheMu.Lock()
	defer parserCacheMu.Unlock()
	now := parserCacheNow()
	pruneParserCacheLocked(now)
	info, err := os.Stat(realpath)
	if err != nil {
		scheduleParserCacheSweepLocked(now)
		return nil, nil, err
	}

	cacheKey := parserCacheKey{
		path:        realpath,
		size:        info.Size(),
		modTime:     info.ModTime().UnixNano(),
		countryCode: countryCode,
	}
	if result, ok := parserCache[cacheKey]; ok {
		if parserCacheTTL > 0 {
			result.expiresAt = now.Add(parserCacheTTL)
			parserCache[cacheKey] = result
			scheduleParserCacheSweepLocked(now)
		}
		return result.ipv4, result.ipv6, nil
	}
	for key := range parserCache {
		if key.path == realpath && (key.size != cacheKey.size || key.modTime != cacheKey.modTime) {
			delete(parserCache, key)
		}
	}

	f, err := os.Open(realpath)
	if err != nil {
		scheduleParserCacheSweepLocked(now)
		return nil, nil, err
	}
	defer f.Close()

	ipv4List, ipv6List, err := parseGeoIPReader(f, countryCode)
	if err != nil {
		scheduleParserCacheSweepLocked(now)
		return ipv4List, ipv6List, err
	}

	if parserCacheTTL > 0 {
		parserCache[cacheKey] = parserResult{
			ipv4:      ipv4List,
			ipv6:      ipv6List,
			expiresAt: now.Add(parserCacheTTL),
		}
		scheduleParserCacheSweepLocked(now)
	}
	return ipv4List, ipv6List, nil
}

func parseGeoIP(data []byte, countryCode string) ([]string, []string, error) {
	return parseGeoIPReader(bytes.NewReader(data), countryCode)
}

func parseGeoIPReader(r io.Reader, countryCode string) ([]string, []string, error) {
	// GeoIPList contains repeated GeoIP messages in field 1. Stream one entry at
	// a time, skipping non-matching countries without decoding their CIDRs, and
	// stop immediately once the requested country is read.
	sr := newProtoStreamReader(r)
	var ccBacking, cidrBacking [64]byte
	ccBuf := ccBacking[:0]
	cidrBuf := cidrBacking[:0]

	for {
		number, wireType, ok, err := sr.readTag()
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			break
		}

		if number == 1 && wireType == protowire.BytesType {
			entryLen, err := sr.readLength()
			if err != nil {
				return nil, nil, err
			}
			sub := sr.subReader(entryLen)
			ipv4List, ipv6List, matched, err := parseGeoIPEntryStream(sub, countryCode, &ccBuf, &cidrBuf)
			if err != nil {
				return nil, nil, err
			}
			if matched {
				return ipv4List, ipv6List, nil
			}
			continue
		}

		if err := sr.skipValue(number, wireType); err != nil {
			return nil, nil, err
		}
	}

	return nil, nil, nil
}

func parseGeoIPEntryStream(sub *protoStreamReader, countryCode string, ccBuf, cidrBuf *[]byte) ([]string, []string, bool, error) {
	var ipv4List, ipv6List []string
	matched := false

	for {
		number, wireType, ok, err := sub.readTag()
		if err != nil {
			return nil, nil, false, err
		}
		if !ok {
			break
		}

		switch {
		case number == 1 && wireType == protowire.BytesType:
			n, err := sub.readLength()
			if err != nil {
				return nil, nil, false, err
			}
			*ccBuf, err = sub.readBytesInto(*ccBuf, n)
			if err != nil {
				return nil, nil, false, err
			}
			matched = string(*ccBuf) == countryCode
			if !matched {
				return nil, nil, false, sub.skipRemaining()
			}
		case number == 2 && wireType == protowire.BytesType:
			n, err := sub.readLength()
			if err != nil {
				return nil, nil, false, err
			}
			*cidrBuf, err = sub.readBytesInto(*cidrBuf, n)
			if err != nil {
				return nil, nil, false, err
			}
			ipBytes, prefixLen, err := decodeCIDRRaw(*cidrBuf)
			if err != nil {
				return nil, nil, false, err
			}
			ip := net.IP(ipBytes)
			ipStr := ip.String()
			if strings.Contains(ipStr, ":") {
				ipv6List = append(ipv6List, fmt.Sprintf("%s/%d", ipStr, prefixLen))
			} else {
				if strings.Contains(ipStr, "198.18.0.0") {
					// 跳过fakeip
					continue
				}
				ipv4List = append(ipv4List, fmt.Sprintf("%s/%d", ipStr, prefixLen))
			}
		default:
			if err := sub.skipValue(number, wireType); err != nil {
				return nil, nil, false, err
			}
		}
	}

	if !matched {
		return nil, nil, false, nil
	}
	return ipv4List, ipv6List, true, nil
}

func decodeCIDRRaw(cidrBytes []byte) ([]byte, uint32, error) {
	var ipBytes []byte
	var prefixLen uint64
	b := cidrBytes
	for len(b) > 0 {
		number, wireType, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, 0, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case number == 1 && wireType == protowire.BytesType:
			raw, consumed := protowire.ConsumeBytes(b)
			if consumed < 0 {
				return nil, 0, protowire.ParseError(consumed)
			}
			ipBytes = raw
			b = b[consumed:]
		case number == 2 && wireType == protowire.VarintType:
			v, consumed := protowire.ConsumeVarint(b)
			if consumed < 0 {
				return nil, 0, protowire.ParseError(consumed)
			}
			prefixLen = v
			b = b[consumed:]
		default:
			consumed := protowire.ConsumeFieldValue(number, wireType, b)
			if consumed < 0 {
				return nil, 0, protowire.ParseError(consumed)
			}
			b = b[consumed:]
		}
	}
	return ipBytes, uint32(prefixLen), nil
}
