package egress

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unsafe"
)

var redactedBytes = []byte("[redacted]")

// jwtNeedle holds pre-split byte slices of a caller's raw bearer JWT so
// streaming SSE scrubbing can length-gate JWT leakage checks in O(1) without
// per-line strings.Split allocations.
type jwtNeedle struct {
	full []byte
	sig  []byte
}

func newJWTNeedle(rawJWT string) jwtNeedle {
	if rawJWT == "" {
		return jwtNeedle{}
	}
	jn := jwtNeedle{full: unsafeStringBytes(rawJWT)}
	// Extract the 3rd compact JWS segment (signature) without allocating a slice.
	dot1 := strings.IndexByte(rawJWT, '.')
	if dot1 > 0 {
		rest := rawJWT[dot1+1:]
		dot2 := strings.IndexByte(rest, '.')
		if dot2 > 0 {
			sig := rest[dot2+1:]
			// Only valid compact 3-part JWS (no 4th part) with >=16-byte signature.
			if strings.IndexByte(sig, '.') < 0 && len(sig) >= 16 {
				jn.sig = unsafeStringBytes(sig)
			}
		}
	}
	return jn
}

// unsafeStringBytes returns a read-only []byte view over s with zero allocation.
// Callers MUST NOT mutate the returned slice.
func unsafeStringBytes(s string) []byte {
	if s == "" {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// SecretScrubber is a precompiled, immutable secret-redaction matcher built
// once per cached secret form set. It preserves exact span=4 substring
// redaction semantics while rejecting non-matching bytes in O(1) using an
// L1-resident 8 KiB 2-byte prefix bitset + compact flat uint32 4-byte table.
type SecretScrubber struct {
	// pairBits is a 65,536-bit (8 KiB) bitset indexed by (b0<<8 | b1) for
	// every 4-byte window present in any secret form.
	pairBits [1024]uint64

	// Open-addressed power-of-2 hash set of all 4-byte windows (little-endian).
	// Entry 0 marks empty; hasZeroWin4 tracks whether the all-zero 4-byte window
	// is present in any secret.
	win4Table   []uint32
	win4Mask    uint32
	hasZeroWin4 bool

	forms [][]byte
	least int
}

// NewSecretScrubber compiles secretForms into a fast immutable SecretScrubber.
func NewSecretScrubber(secretForms []string) *SecretScrubber {
	sc := &SecretScrubber{least: span}
	totalWin4 := 0
	for _, s := range secretForms {
		if len(s) == 0 {
			continue
		}
		b := []byte(s)
		sc.forms = append(sc.forms, b)
		if len(b) < sc.least {
			sc.least = len(b)
		}
		if len(b) >= span {
			totalWin4 += len(b) - span + 1
		}
	}
	if len(sc.forms) == 0 {
		return sc
	}
	if sc.least < span || totalWin4 == 0 {
		return sc
	}

	// Size open-addressed table at <= 25% load factor for ~1.1 average probes.
	size := uint32(64)
	for int(size) < totalWin4*4 {
		size <<= 1
	}
	sc.win4Table = make([]uint32, size)
	sc.win4Mask = size - 1

	for _, f := range sc.forms {
		for i := 0; i <= len(f)-span; i++ {
			pair := uint16(f[i])<<8 | uint16(f[i+1])
			sc.pairBits[pair>>6] |= 1 << (pair & 63)

			w := binary.LittleEndian.Uint32(f[i : i+4])
			if w == 0 {
				sc.hasZeroWin4 = true
				continue
			}
			slot := hashWin4(w) & sc.win4Mask
			for {
				cur := sc.win4Table[slot]
				if cur == w {
					break
				}
				if cur == 0 {
					sc.win4Table[slot] = w
					break
				}
				slot = (slot + 1) & sc.win4Mask
			}
		}
	}
	return sc
}

// Wipe zeroes all secret byte slices held by the scrubber.
func (sc *SecretScrubber) Wipe() {
	if sc == nil {
		return
	}
	for _, f := range sc.forms {
		clear(f)
	}
	clear(sc.pairBits[:])
	clear(sc.win4Table)
}

func hashWin4(w uint32) uint32 {
	// Murmur3 32-bit finalizer mix — uniform distribution across power-of-2 mask.
	w ^= w >> 16
	w *= 0x85ebca6b
	w ^= w >> 13
	return w
}

func (sc *SecretScrubber) hasWin4(w uint32) bool {
	if w == 0 {
		return sc.hasZeroWin4
	}
	slot := hashWin4(w) & sc.win4Mask
	for {
		cur := sc.win4Table[slot]
		if cur == w {
			return true
		}
		if cur == 0 {
			return false
		}
		slot = (slot + 1) & sc.win4Mask
	}
}

// maxSharedAt computes the exact maximal prefix of src starting at index 0
// that appears anywhere inside any form of sc, given that src[:4] is already
// known to match at least one 4-byte window in sc.
func (sc *SecretScrubber) maxSharedAt(src []byte) int {
	best := 0
	needle := src[:span]
	for _, f := range sc.forms {
		if len(f) < span {
			continue
		}
		off := 0
		for off <= len(f)-span {
			idx := bytes.Index(f[off:], needle)
			if idx < 0 {
				break
			}
			pos := off + idx
			k := span
			limit := len(src)
			if rem := len(f) - pos; rem < limit {
				limit = rem
			}
			for k < limit && src[k] == f[pos+k] {
				k++
			}
			if k > best {
				best = k
				if best == len(src) {
					return best
				}
			}
			off = pos + 1
		}
	}
	return best
}

// hasSecretMatchFast reports the first byte offset in src where a >= span
// secret substring matches, or -1 if src contains zero secret matches.
func (sc *SecretScrubber) firstSecretMatchFast(src []byte) int {
	limit := len(src) - span
	for i := 0; i <= limit; i++ {
		pair := uint16(src[i])<<8 | uint16(src[i+1])
		if (sc.pairBits[pair>>6] & (1 << (pair & 63))) == 0 {
			continue
		}
		w := binary.LittleEndian.Uint32(src[i : i+4])
		if sc.hasWin4(w) {
			return i
		}
	}
	return -1
}

// ScrubBytes redacts all span-byte (or shorter if a secret is < span) shared
// substrings of sc.forms and exact occurrences of jn (rawJWT + signature) from
// src. When src contains no matches, it returns src directly with zero
// allocations and zero copies.
//
// When redaction is needed, dst is used as scratch space (reused by callers
// across SSE lines) and the redacted slice is returned.
func (sc *SecretScrubber) ScrubBytes(src, dst []byte, jn jwtNeedle) []byte {
	if len(src) == 0 {
		return src
	}

	out := src
	mutated := false

	if sc != nil && len(sc.forms) > 0 {
		if sc.least == span {
			if len(src) >= span {
				if first := sc.firstSecretMatchFast(src); first >= 0 {
					out = sc.redactFastFrom(src, dst[:0], first)
					mutated = true
				}
			}
		} else {
			// Short secret (< 4 bytes): preserve exact reference semantics.
			out, mutated = sc.redactShort(src, dst[:0])
		}
	}

	// Length-gated JWT leakage check: skips 99.99% of ~100 B SSE lines in 1 compare.
	if len(jn.full) > 0 && len(out) >= len(jn.full) && bytes.Contains(out, jn.full) {
		out = bytes.ReplaceAll(out, jn.full, redactedBytes)
		mutated = true
	}
	if len(jn.sig) >= 16 && len(out) >= len(jn.sig) && bytes.Contains(out, jn.sig) {
		out = bytes.ReplaceAll(out, jn.sig, redactedBytes)
		mutated = true
	}

	if !mutated {
		return src
	}
	return out
}

func (sc *SecretScrubber) redactFastFrom(src, dst []byte, first int) []byte {
	if cap(dst) < len(src)+16 {
		dst = make([]byte, 0, len(src)+16)
	}
	dst = append(dst, src[:first]...)
	limit := len(src) - span
	i := first
	for i < len(src) {
		if i <= limit {
			pair := uint16(src[i])<<8 | uint16(src[i+1])
			if (sc.pairBits[pair>>6] & (1 << (pair & 63))) != 0 {
				w := binary.LittleEndian.Uint32(src[i : i+4])
				if sc.hasWin4(w) {
					n := sc.maxSharedAt(src[i:])
					if n >= span {
						dst = append(dst, redactedBytes...)
						i += n
						continue
					}
				}
			}
		}
		dst = append(dst, src[i])
		i++
	}
	return dst
}

func (sc *SecretScrubber) redactShort(src, dst []byte) ([]byte, bool) {
	matched := false
	for i := 0; i < len(src); {
		n := 0
		for _, f := range sc.forms {
			if m := sharedBytes(src[i:], f); m > n {
				n = m
			}
		}
		if n < sc.least {
			if matched {
				dst = append(dst, src[i])
			}
			i++
			continue
		}
		if !matched {
			dst = append(dst, src[:i]...)
			matched = true
		}
		dst = append(dst, redactedBytes...)
		i += n
	}
	if !matched {
		return src, false
	}
	return dst, true
}

func sharedBytes(text, secret []byte) int {
	n := 0
	for n < len(text) && bytes.Contains(secret, text[:n+1]) {
		n++
	}
	return n
}

// ScrubString redacts secrets and JWT needles from s, returning s directly
// with zero allocations when no match is present.
func (sc *SecretScrubber) ScrubString(s string, jn jwtNeedle) string {
	if s == "" {
		return ""
	}
	raw := unsafeStringBytes(s)
	out := sc.ScrubBytes(raw, nil, jn)
	if len(out) == len(raw) && (len(out) == 0 || &out[0] == &raw[0]) {
		return s
	}
	return string(out)
}

// ScrubExactBytes strips exact occurrences of secret forms and jn from binary
// payloads without corrupting unrelated 4-byte binary sequences, avoiding
// allocation when no form matches.
func (sc *SecretScrubber) ScrubExactBytes(raw []byte, jn jwtNeedle) []byte {
	out := raw
	if sc != nil {
		for _, f := range sc.forms {
			if len(f) > 0 && len(out) >= len(f) && bytes.Contains(out, f) {
				out = bytes.ReplaceAll(out, f, redactedBytes)
			}
		}
	}
	if len(jn.full) > 0 && len(out) >= len(jn.full) && bytes.Contains(out, jn.full) {
		out = bytes.ReplaceAll(out, jn.full, redactedBytes)
	}
	return out
}
