package parseGeoIP

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"google.golang.org/protobuf/encoding/protowire"
)

const maxLookupCacheEntries = 256

type lookupFileMeta struct {
	path    string
	size    int64
	modTime int64
}

var (
	lookupCacheMu    sync.Mutex
	lookupCacheMeta  lookupFileMeta
	lookupCacheItems = make(map[netip.Addr]string)
)

// IsISO2CountryCode reports whether code is a 2-letter ISO-3166-1 region code,
// excluding non-country pseudo entries carried in geoip.dat (e.g. PRIVATE,
// CLOUDFLARE, GOOGLE) and unknown placeholders (XX, ZZ, T1).
func IsISO2CountryCode(code string) bool {
	if len(code) != 2 {
		return false
	}
	if code == "XX" || code == "ZZ" || code == "T1" {
		return false
	}
	return code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// LookupCountry resolves a single IP address to its uppercase 2-letter ISO
// country code from the named GeoIP asset file (typically "geoip.dat").
func LookupCountry(filename string, addr netip.Addr) (string, error) {
	if !addr.IsValid() {
		return "", nil
	}
	addr = addr.Unmap()
	res, err := LookupCountries(filename, []netip.Addr{addr})
	if err != nil {
		return "", err
	}
	return res[addr], nil
}

// LookupCountries resolves multiple IP addresses in a single streaming scan of
// the GeoIP protobuf asset without reading the full file into memory.
func LookupCountries(filename string, addrs []netip.Addr) (map[netip.Addr]string, error) {
	result := make(map[netip.Addr]string, len(addrs))
	if len(addrs) == 0 {
		return result, nil
	}
	realpath, err := asset.GetV2rayLocationAsset(filename)
	if err != nil {
		return result, err
	}
	info, err := os.Stat(realpath)
	if err != nil {
		return result, err
	}
	meta := lookupFileMeta{
		path:    realpath,
		size:    info.Size(),
		modTime: info.ModTime().UnixNano(),
	}

	var misses []netip.Addr
	seen := make(map[netip.Addr]struct{}, len(addrs))

	lookupCacheMu.Lock()
	if lookupCacheMeta != meta {
		lookupCacheMeta = meta
		lookupCacheItems = make(map[netip.Addr]string)
	}
	for _, raw := range addrs {
		if !raw.IsValid() {
			continue
		}
		addr := raw.Unmap()
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if cc, ok := lookupCacheItems[addr]; ok {
			if cc != "" {
				result[addr] = cc
			}
			continue
		}
		misses = append(misses, addr)
	}
	lookupCacheMu.Unlock()

	if len(misses) == 0 {
		return result, nil
	}

	f, err := os.Open(realpath)
	if err != nil {
		return result, err
	}
	defer f.Close()

	matched, err := lookupCountriesInReader(f, misses)
	if err != nil {
		return result, err
	}

	lookupCacheMu.Lock()
	if lookupCacheMeta == meta {
		if len(lookupCacheItems)+len(misses) > maxLookupCacheEntries {
			lookupCacheItems = make(map[netip.Addr]string)
		}
		for _, addr := range misses {
			cc := matched[addr]
			lookupCacheItems[addr] = cc
			if cc != "" {
				result[addr] = cc
			}
		}
	} else {
		for _, addr := range misses {
			if cc := matched[addr]; cc != "" {
				result[addr] = cc
			}
		}
	}
	lookupCacheMu.Unlock()

	return result, nil
}

func lookupCountriesInData(data []byte, targets []netip.Addr) (map[netip.Addr]string, error) {
	return lookupCountriesInReader(bytes.NewReader(data), targets)
}

func lookupCountriesInReader(r io.Reader, targets []netip.Addr) (map[netip.Addr]string, error) {
	out := make(map[netip.Addr]string, len(targets))
	if len(targets) == 0 {
		return out, nil
	}
	bestBits := make([]int, len(targets))
	bestCode := make([]string, len(targets))
	entryBestBits := make([]int, len(targets))
	for i := range bestBits {
		bestBits[i] = -1
	}

	sr := newProtoStreamReader(r)
	var ccBacking, cidrBacking [64]byte
	ccBuf := ccBacking[:0]
	cidrBuf := cidrBacking[:0]

	for {
		number, wireType, ok, err := sr.readTag()
		if err != nil {
			return out, err
		}
		if !ok {
			break
		}

		if number == 1 && wireType == protowire.BytesType {
			entryLen, err := sr.readLength()
			if err != nil {
				return out, err
			}
			sub := sr.subReader(entryLen)
			if err := scanGeoIPEntryStream(sub, targets, bestBits, bestCode, entryBestBits, &ccBuf, &cidrBuf); err != nil {
				return out, err
			}
			continue
		}

		if err := sr.skipValue(number, wireType); err != nil {
			return out, err
		}
	}

	for i, target := range targets {
		if bestCode[i] != "" {
			out[target] = bestCode[i]
		}
	}
	return out, nil
}

func scanGeoIPEntryStream(sub *protoStreamReader, targets []netip.Addr, bestBits []int, bestCode []string, entryBestBits []int, ccBuf, cidrBuf *[]byte) error {
	for i := range entryBestBits {
		entryBestBits[i] = -1
	}
	var cc string
	seenCC := false
	hasMatch := false

	for {
		number, wireType, ok, err := sub.readTag()
		if err != nil {
			return err
		}
		if !ok {
			break
		}

		switch {
		case number == 1 && wireType == protowire.BytesType:
			n, err := sub.readLength()
			if err != nil {
				return err
			}
			*ccBuf, err = sub.readBytesInto(*ccBuf, n)
			if err != nil {
				return err
			}
			cc = strings.ToUpper(strings.TrimSpace(string(*ccBuf)))
			seenCC = true
			if !IsISO2CountryCode(cc) {
				// Non-country entries (PRIVATE, CLOUDFLARE, etc.) can skip
				// their entire CIDR payload without decoding it.
				return sub.skipRemaining()
			}
		case number == 2 && wireType == protowire.BytesType:
			n, err := sub.readLength()
			if err != nil {
				return err
			}
			*cidrBuf, err = sub.readBytesInto(*cidrBuf, n)
			if err != nil {
				return err
			}
			prefix, valid, err := decodeCIDRPrefix(*cidrBuf)
			if err != nil {
				return err
			}
			if !valid {
				continue
			}
			bits := prefix.Bits()
			for i, target := range targets {
				if bits <= bestBits[i] || bits <= entryBestBits[i] || target.Is6() != prefix.Addr().Is6() {
					continue
				}
				if prefix.Contains(target) {
					entryBestBits[i] = bits
					hasMatch = true
				}
			}
		default:
			if err := sub.skipValue(number, wireType); err != nil {
				return err
			}
		}
	}

	if hasMatch && seenCC && IsISO2CountryCode(cc) {
		for i, bits := range entryBestBits {
			if bits > bestBits[i] {
				bestBits[i] = bits
				bestCode[i] = cc
			}
		}
	}
	return nil
}

func decodeCIDRPrefix(cidrBytes []byte) (netip.Prefix, bool, error) {
	var ipBytes []byte
	var prefixLen uint64
	b := cidrBytes
	for len(b) > 0 {
		number, wireType, n := protowire.ConsumeTag(b)
		if n < 0 {
			return netip.Prefix{}, false, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case number == 1 && wireType == protowire.BytesType:
			raw, consumed := protowire.ConsumeBytes(b)
			if consumed < 0 {
				return netip.Prefix{}, false, protowire.ParseError(consumed)
			}
			ipBytes = raw
			b = b[consumed:]
		case number == 2 && wireType == protowire.VarintType:
			v, consumed := protowire.ConsumeVarint(b)
			if consumed < 0 {
				return netip.Prefix{}, false, protowire.ParseError(consumed)
			}
			prefixLen = v
			b = b[consumed:]
		default:
			consumed := protowire.ConsumeFieldValue(number, wireType, b)
			if consumed < 0 {
				return netip.Prefix{}, false, protowire.ParseError(consumed)
			}
			b = b[consumed:]
		}
	}

	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.Prefix{}, false, nil
	}
	addr = addr.Unmap()
	maxBits := uint64(addr.BitLen())
	if prefixLen > maxBits {
		return netip.Prefix{}, false, nil
	}
	return netip.PrefixFrom(addr, int(prefixLen)), true, nil
}
