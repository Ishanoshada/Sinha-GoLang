// Package hashing implements the Sinha sponge hash/MAC/fingerprint and the
// non-cryptographic SinhaRoll polynomial rolling hash.
package hashing

import (
	"errors"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

// HashLetters is the default number of Sinhala letters in sinha_hash output.
const HashLetters = 43

// SinhaHash is a streaming sponge hash; domain 8 is hash and domain 9 is MAC.
type SinhaHash struct {
	st   [64]byte
	buf  []byte
	norm bool
}

// NewSinhaHash creates a streaming sponge hash. data may be nil, a string, or
// []byte; domain is typically core.DOMHash (8) or core.DOMMac (9).
func NewSinhaHash(data any, domain int, normalize bool) (*SinhaHash, error) {
	if domain < 0 || domain > 255 {
		return nil, errors.New("domain must fit in a byte")
	}
	h := &SinhaHash{norm: normalize}
	copy(h.st[48:56], "SINHA-v2")
	h.st[56] = byte(domain)
	h.st[57] = core.Rate
	core.P(h.st[:])
	if data != nil {
		raw, err := core.BytesOf(data, normalize)
		if err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			if _, err := h.Update(raw); err != nil {
				return nil, err
			}
		}
	}
	return h, nil
}

// Update absorbs data (string or []byte) into the hash state.
func (h *SinhaHash) Update(data any) (*SinhaHash, error) {
	raw, err := core.BytesOf(data, h.norm)
	if err != nil {
		return h, err
	}
	h.buf = append(h.buf, raw...)
	size := len(h.buf) - len(h.buf)%core.Rate
	for i := 0; i < size; i += core.Rate {
		core.XORInto(h.st[:], 0, h.buf[i:i+core.Rate])
		core.P(h.st[:])
	}
	h.buf = append(h.buf[:0], h.buf[size:]...)
	return h, nil
}

// Copy returns an independent copy of the hash state.
func (h *SinhaHash) Copy() *SinhaHash {
	out := &SinhaHash{st: h.st, norm: h.norm}
	out.buf = append([]byte(nil), h.buf...)
	return out
}

// Digest squeezes nbytes bytes from the sponge.
func (h *SinhaHash) Digest(nbytes int) ([]byte, error) {
	if nbytes < 0 {
		return nil, errors.New("nbytes must be non-negative")
	}
	if nbytes == 0 {
		return []byte{}, nil
	}
	state := h.st
	last := make([]byte, 0, len(h.buf)+core.Rate)
	last = append(last, h.buf...)
	last = append(last, 0x80)
	for len(last)%core.Rate != 0 {
		last = append(last, 0)
	}
	for i := 0; i < len(last); i += core.Rate {
		core.XORInto(state[:], 0, last[i:i+core.Rate])
		core.P(state[:])
	}
	out := make([]byte, 0, nbytes)
	for len(out) < nbytes {
		out = append(out, state[:core.Rate]...)
		core.P(state[:])
	}
	return out[:nbytes], nil
}

// BytesToLetters converts raw bytes to count Sinhala letters (zero-padding
// the final 3-byte group as needed).
func BytesToLetters(raw []byte, count int) (string, error) {
	if count < 0 {
		return "", errors.New("count must be non-negative")
	}
	padded := append([]byte(nil), raw...)
	for len(padded)%3 != 0 {
		padded = append(padded, 0)
	}
	text, err := encoding.ToLetters(padded)
	if err != nil {
		return "", err
	}
	runes := []rune(text)
	if count > len(runes) {
		count = len(runes)
	}
	return string(runes[:count]), nil
}

// Letters squeezes a digest long enough for n Sinhala letters, groups it, and
// returns exactly n letters.
func (h *SinhaHash) Letters(n int, group int) (string, error) {
	if n < 0 {
		return "", errors.New("n must be non-negative")
	}
	nbytes := 3 * ((n + 3) / 4)
	raw, err := h.Digest(nbytes)
	if err != nil {
		return "", err
	}
	letters, err := BytesToLetters(raw, n)
	if err != nil {
		return "", err
	}
	return encoding.Group(letters, group), nil
}

// Hash hashes data into letters Sinhala characters.
func Hash(data any, letters int, group int, normalize bool) (string, error) {
	h, err := NewSinhaHash(nil, core.DOMHash, normalize)
	if err != nil {
		return "", err
	}
	if _, err := h.Update(data); err != nil {
		return "", err
	}
	return h.Letters(letters, group)
}

// Fingerprint returns a short human-comparable fingerprint (not
// collision-resistant).
func Fingerprint(data any, letters int) (string, error) {
	return Hash(data, letters, 0, true)
}

// MAC computes a sponge-based MAC tag in Sinhala letters.
func MAC(key any, data any, letters int) (string, error) {
	keyBytes, err := core.BytesOf(key, false)
	if err != nil {
		return "", err
	}
	h, err := NewSinhaHash(nil, core.DOMMac, false)
	if err != nil {
		return "", err
	}
	prefix := append(core.U32BE(len(keyBytes)), keyBytes...)
	if _, err := h.Update(prefix); err != nil {
		return "", err
	}
	// Python computes _bytes(data) with default normalize=True before updating
	// the non-normalizing MAC hasher.
	dataBytes, err := core.BytesOf(data, true)
	if err != nil {
		return "", err
	}
	if _, err := h.Update(dataBytes); err != nil {
		return "", err
	}
	return h.Letters(letters, 0)
}

// MACVerify verifies a MAC tag in constant time.
func MACVerify(key any, data any, tag string, letters int) (bool, error) {
	expected, err := MAC(key, data, letters)
	if err != nil {
		return false, err
	}
	if len([]rune(expected)) != len([]rune(tag)) {
		return false, nil
	}
	return core.ConstantTimeEqualStrings(expected, tag), nil
}
