package parseGeoIP

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"google.golang.org/protobuf/encoding/protowire"
)

type parserResult struct {
	ipv4 []string
	ipv6 []string
}

type parserCacheKey struct {
	path        string
	size        int64
	modTime     int64
	countryCode string
}

var parserCache = make(map[parserCacheKey]parserResult)
var parserCacheMu sync.Mutex

func Parser(filename string, countryCode string) ([]string, []string, error) {
	realpath, err := asset.GetV2rayLocationAsset(filename)
	if err != nil {
		return nil, nil, err
	}
	// Serialize misses, including stat, so a waiter cannot restore an old generation.
	parserCacheMu.Lock()
	defer parserCacheMu.Unlock()
	info, err := os.Stat(realpath)
	if err != nil {
		return nil, nil, err
	}

	cacheKey := parserCacheKey{
		path:        realpath,
		size:        info.Size(),
		modTime:     info.ModTime().UnixNano(),
		countryCode: countryCode,
	}
	if result, ok := parserCache[cacheKey]; ok {
		return result.ipv4, result.ipv6, nil
	}
	for key := range parserCache {
		if key.path == realpath && (key.size != cacheKey.size || key.modTime != cacheKey.modTime) {
			delete(parserCache, key)
		}
	}

	f, err := os.Open(realpath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	ipv4List, ipv6List, err := parseGeoIPReader(f, countryCode)
	if err != nil {
		return ipv4List, ipv6List, err
	}

	parserCache[cacheKey] = parserResult{ipv4: ipv4List, ipv6: ipv6List}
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
