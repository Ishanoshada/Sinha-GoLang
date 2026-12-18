package hashing

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/internal/nfc"
)

// DOMRoll is the sponge domain for rolling-hash seed expansion.
const DOMRoll = core.DOMRoll

// P61 is the Mersenne prime 2^61 - 1 used as the rolling hash modulus.
const P61 uint64 = (1 << 61) - 1

const a64 uint64 = 0x9E3779B97F4A7C15

// SinhaRoll is a non-cryptographic polynomial hash for hash tables and text
// search.
type SinhaRoll struct {
	base uint64
	norm bool
}

// NewSinhaRoll creates a rolling hash. Pass seed == nil for a random base, or
// a string/[]byte for a deterministic base. normalize controls NFC
// normalization of string inputs to Hash/Bucket (default true).
func NewSinhaRoll(seed any, normalize bool) (*SinhaRoll, error) {
	var raw []byte
	if seed == nil {
		var err error
		raw, err = core.RandomBytes(16)
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		raw, err = core.BytesOf(seed, false)
		if err != nil {
			return nil, err
		}
	}
	seedBytes := core.XOF(raw, 8, DOMRoll)
	value := binary.BigEndian.Uint64(seedBytes)
	base := value%(P61-1024) + 512
	return &SinhaRoll{base: base, norm: normalize}, nil
}

// Base returns the derived polynomial base.
func (r *SinhaRoll) Base() uint64 { return r.base }

func (r *SinhaRoll) vals(value any) ([]uint64, error) {
	switch v := value.(type) {
	case string:
		if r.norm {
			v = nfc.Normalize(v)
		}
		out := make([]uint64, 0, utf8.RuneCountInString(v))
		for _, ch := range v {
			out = append(out, uint64(ch)+1)
		}
		return out, nil
	case []byte:
		out := make([]uint64, len(v))
		for i, b := range v {
			out[i] = uint64(b) + 1
		}
		return out, nil
	case nil:
		return nil, errors.New("value must be text or bytes")
	default:
		return nil, errors.New("value must be text or bytes")
	}
}

func modP61(x uint64) uint64 {
	r := (x & P61) + (x >> 61)
	if r >= P61 {
		r -= P61
	}
	return r
}

func addModP61(a, b uint64) uint64 {
	if b >= P61 {
		b = modP61(b)
	}
	r := a + b
	if r >= P61 {
		r -= P61
	}
	return r
}

func mulModP61(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	// 2^64 == 8 (mod 2^61 - 1).
	low, carry := bits.Add64(lo, hi<<3, 0)
	r := modP61(low)
	if carry != 0 {
		r += 8
		if r >= P61 {
			r -= P61
		}
	}
	return r
}

// Hash computes the 61-bit polynomial hash of value.
func (r *SinhaRoll) Hash(value any) (uint64, error) {
	values, err := r.vals(value)
	if err != nil {
		return 0, err
	}
	var result uint64
	for _, item := range values {
		result = addModP61(mulModP61(result, r.base), item)
	}
	return result, nil
}

// BucketOf maps a hash value into [0, count).
func BucketOf(value uint64, count int) int {
	if count <= 0 {
		return 0
	}
	scaled := value * a64
	hi, _ := bits.Mul64(scaled, uint64(count))
	return int(hi)
}

// Bucket maps value into [0, count).
func (r *SinhaRoll) Bucket(value any, count int) (int, error) {
	h, err := r.Hash(value)
	if err != nil {
		return 0, err
	}
	return BucketOf(h, count), nil
}

// FindAll returns every index where pattern occurs in text (measured in
// Unicode code points, matching Python string indexing).
func (r *SinhaRoll) FindAll(text, pattern string) []int {
	textRunes := []rune(text)
	patternRunes := []rune(pattern)
	textValues := make([]uint64, len(textRunes))
	patternValues := make([]uint64, len(patternRunes))
	for i, ch := range textRunes {
		textValues[i] = uint64(ch) + 1
	}
	for i, ch := range patternRunes {
		patternValues[i] = uint64(ch) + 1
	}
	textSize, patternSize := len(textValues), len(patternValues)
	if patternSize == 0 || patternSize > textSize {
		return []int{}
	}
	var patternHash, windowHash uint64
	for i := 0; i < patternSize; i++ {
		patternHash = addModP61(mulModP61(patternHash, r.base), patternValues[i])
		windowHash = addModP61(mulModP61(windowHash, r.base), textValues[i])
	}
	leading := uint64(1)
	for i := 0; i < patternSize-1; i++ {
		leading = mulModP61(leading, r.base)
	}
	hits := []int{}
	for i := 0; i <= textSize-patternSize; i++ {
		if windowHash == patternHash {
			equal := true
			for j := 0; j < patternSize; j++ {
				if textValues[i+j] != patternValues[j] {
					equal = false
					break
				}
			}
			if equal {
				hits = append(hits, i)
			}
		}
		if i+patternSize < textSize {
			removed := mulModP61(textValues[i], leading)
			diff := (windowHash + P61 - removed) % P61
			windowHash = addModP61(mulModP61(diff, r.base), textValues[i+patternSize])
		}
	}
	return hits
}
