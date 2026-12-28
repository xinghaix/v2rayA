package dns

import (
	"math/bits"
)

const (
	domainSlotOffMask = (uint64(1) << 40) - 1
	domainSlotLenMask = uint64(0xffff)
	domainSlotLenShf  = 40
	domainSlotFprint  = 56
	maxCompactDomLen  = 0xffff
)

// compactDomainSet stores normalized ASCII domain patterns in a single flat
// byte arena indexed by a pointer-free open-addressed uint64 table.
//
// Because neither slice contains pointers, the Go GC marks the entire set in
// O(1) time regardless of whether it holds 10 or 108,000 geosite patterns,
// while lookup remains zero-allocation and cache-friendly.
type compactDomainSet struct {
	arena []byte
	table []uint64 // 0 = empty; [fp:8][len:16][off:40]
	count int
}

func (s *compactDomainSet) len() int {
	return s.count
}

func hashDomainString(v string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(v); i++ {
		h ^= uint64(v[i])
		h *= prime64
	}
	// Avalanche bits so both high fingerprint bits and Lemire range reduction
	// distribute uniformly across short domain labels.
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

func hashDomainBytes(v []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for _, b := range v {
		h ^= uint64(b)
		h *= prime64
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

func packDomainSlot(off, length uint64, fp uint8) uint64 {
	return (uint64(fp) << domainSlotFprint) | (length << domainSlotLenShf) | off
}

func (s *compactDomainSet) reserve(entries int, avgBytes int) {
	if entries <= s.count {
		return
	}
	if avgBytes <= 0 {
		avgBytes = 16
	}
	wantArena := entries * avgBytes
	if cap(s.arena) < wantArena {
		na := make([]byte, len(s.arena), wantArena)
		copy(na, s.arena)
		s.arena = na
	}
	wantTable := entries + entries/3 + 1
	if wantTable < 8 {
		wantTable = 8
	}
	if len(s.table) < wantTable {
		s.rehash(wantTable)
	}
}

func (s *compactDomainSet) contains(v string) bool {
	n := uint64(len(s.table))
	if n == 0 || len(v) == 0 || len(v) > maxCompactDomLen {
		return false
	}
	h := hashDomainString(v)
	fp := uint8(h >> domainSlotFprint)
	idx, _ := bits.Mul64(h, n)
	for {
		entry := s.table[idx]
		if entry == 0 {
			return false
		}
		if uint8(entry>>domainSlotFprint) == fp && int((entry>>domainSlotLenShf)&domainSlotLenMask) == len(v) {
			off := entry & domainSlotOffMask
			if string(s.arena[off:off+uint64(len(v))]) == v {
				return true
			}
		}
		idx++
		if idx == n {
			idx = 0
		}
	}
}

func (s *compactDomainSet) addNormalizedBytes(v []byte) bool {
	if len(v) == 0 || len(v) > maxCompactDomLen {
		return false
	}
	if len(s.table) == 0 {
		s.table = make([]uint64, 8)
	} else if (s.count+1)*4 >= len(s.table)*3 {
		next := len(s.table) * 2
		if next < 8 {
			next = 8
		}
		s.rehash(next)
	}

	h := hashDomainBytes(v)
	fp := uint8(h >> domainSlotFprint)
	n := uint64(len(s.table))
	idx, _ := bits.Mul64(h, n)
	for {
		entry := s.table[idx]
		if entry == 0 {
			off := uint64(len(s.arena))
			if off > domainSlotOffMask {
				return false
			}
			s.arena = append(s.arena, v...)
			s.table[idx] = packDomainSlot(off, uint64(len(v)), fp)
			s.count++
			return true
		}
		if uint8(entry>>domainSlotFprint) == fp && int((entry>>domainSlotLenShf)&domainSlotLenMask) == len(v) {
			off := entry & domainSlotOffMask
			if bytesEqual(s.arena[off:off+uint64(len(v))], v) {
				return false
			}
		}
		idx++
		if idx == n {
			idx = 0
		}
	}
}

func (s *compactDomainSet) addNormalizedString(v string) bool {
	if len(v) == 0 || len(v) > maxCompactDomLen {
		return false
	}
	if len(s.table) == 0 {
		s.table = make([]uint64, 8)
	} else if (s.count+1)*4 >= len(s.table)*3 {
		next := len(s.table) * 2
		if next < 8 {
			next = 8
		}
		s.rehash(next)
	}

	h := hashDomainString(v)
	fp := uint8(h >> domainSlotFprint)
	n := uint64(len(s.table))
	idx, _ := bits.Mul64(h, n)
	for {
		entry := s.table[idx]
		if entry == 0 {
			off := uint64(len(s.arena))
			if off > domainSlotOffMask {
				return false
			}
			s.arena = append(s.arena, v...)
			s.table[idx] = packDomainSlot(off, uint64(len(v)), fp)
			s.count++
			return true
		}
		if uint8(entry>>domainSlotFprint) == fp && int((entry>>domainSlotLenShf)&domainSlotLenMask) == len(v) {
			off := entry & domainSlotOffMask
			if string(s.arena[off:off+uint64(len(v))]) == v {
				return false
			}
		}
		idx++
		if idx == n {
			idx = 0
		}
	}
}

func (s *compactDomainSet) rehash(newSize int) {
	if newSize < s.count+1 {
		newSize = s.count + 1
	}
	nt := make([]uint64, newSize)
	n := uint64(newSize)
	for _, entry := range s.table {
		if entry == 0 {
			continue
		}
		off := entry & domainSlotOffMask
		l := (entry >> domainSlotLenShf) & domainSlotLenMask
		h := hashDomainBytes(s.arena[off : off+l])
		idx, _ := bits.Mul64(h, n)
		for nt[idx] != 0 {
			idx++
			if idx == n {
				idx = 0
			}
		}
		nt[idx] = entry
	}
	s.table = nt
}

// seal shrinks backing slices after rule compilation so large geosite sets do
// not retain power-of-two growth slack for the lifetime of the core process.
func (s *compactDomainSet) seal() {
	if s.count == 0 {
		s.arena = nil
		s.table = nil
		return
	}
	if cap(s.arena)-len(s.arena) > 4096 {
		tight := make([]byte, len(s.arena))
		copy(tight, s.arena)
		s.arena = tight
	}
	target := s.count + s.count/3 + 1
	if target < 4 {
		target = 4
	}
	if len(s.table) > target+target/8 {
		s.rehash(target)
	}
}

func bytesEqual(a, b []byte) bool {
	return string(a) == string(b)
}

// normalizeDomainBytes strips a trailing dot and ASCII-lowercases b using buf
// on the stack when possible to avoid heap allocations during geosite streaming.
func normalizeDomainBytes(b []byte, buf *[256]byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '.' {
		b = b[:len(b)-1]
	}
	if len(b) == 0 {
		return nil
	}
	for i := 0; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			var out []byte
			if len(b) <= len(buf) {
				out = buf[:len(b)]
			} else {
				out = make([]byte, len(b))
			}
			copy(out, b[:i])
			for j := i; j < len(b); j++ {
				c := b[j]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				out[j] = c
			}
			return out
		}
	}
	return b
}
