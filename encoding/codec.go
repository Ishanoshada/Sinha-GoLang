// Package encoding implements Sinhala 6-bit encoding, key formatting, and
// GF(2^6) error-detecting check letters.
package encoding

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/Ishanoshada/Sinha-GoLang/core"
)

// Alphabet is the canonical 64-letter Sinhala alphabet used as 6-bit symbols
// (U+0D85..U+0DC6 where Unicode category is Lo, plus U+0DE6..U+0DEA).
var Alphabet = []rune{
	'\u0D85', '\u0D86', '\u0D87', '\u0D88', '\u0D89', '\u0D8A', '\u0D8B', '\u0D8C',
	'\u0D8D', '\u0D8E', '\u0D8F', '\u0D90', '\u0D91', '\u0D92', '\u0D93', '\u0D94',
	'\u0D95', '\u0D96', '\u0D9A', '\u0D9B', '\u0D9C', '\u0D9D', '\u0D9E', '\u0D9F',
	'\u0DA0', '\u0DA1', '\u0DA2', '\u0DA3', '\u0DA4', '\u0DA5', '\u0DA6', '\u0DA7',
	'\u0DA8', '\u0DA9', '\u0DAA', '\u0DAB', '\u0DAC', '\u0DAD', '\u0DAE', '\u0DAF',
	'\u0DB0', '\u0DB1', '\u0DB3', '\u0DB4', '\u0DB5', '\u0DB6', '\u0DB7', '\u0DB8',
	'\u0DB9', '\u0DBA', '\u0DBB', '\u0DBD', '\u0DC0', '\u0DC1', '\u0DC2', '\u0DC3',
	'\u0DC4', '\u0DC5', '\u0DC6', '\u0DE6', '\u0DE7', '\u0DE8', '\u0DE9', '\u0DEA',
}

var indexMap [65536]int16

func init() {
	for i := range indexMap {
		indexMap[i] = -1
	}
	for i, ch := range Alphabet {
		indexMap[ch] = int16(i)
	}
}

// SymbolIndex returns the 0..63 index of ch in the Sinhala alphabet, or -1.
func SymbolIndex(ch rune) int {
	if ch < 0 || ch >= 65536 {
		return -1
	}
	return int(indexMap[ch])
}

// IsSpace mirrors Python's str.isspace() for the characters relevant to
// Sinha key/ciphertext input.
func IsSpace(ch rune) bool {
	if ch >= 0x1c && ch <= 0x1f {
		return true
	}
	if ch == 0x85 {
		return true
	}
	return unicode.IsSpace(ch)
}

// ToLetters encodes bytes (length must be a multiple of 3) as Sinhala letters.
func ToLetters(data []byte) (string, error) {
	if len(data)%3 != 0 {
		return "", errors.New("Encoded data length must be divisible by 3")
	}
	var b strings.Builder
	b.Grow(len(data) / 3 * 4)
	for i := 0; i < len(data); i += 3 {
		value := int(data[i])<<16 | int(data[i+1])<<8 | int(data[i+2])
		b.WriteRune(Alphabet[(value>>18)&63])
		b.WriteRune(Alphabet[(value>>12)&63])
		b.WriteRune(Alphabet[(value>>6)&63])
		b.WriteRune(Alphabet[value&63])
	}
	return b.String(), nil
}

// FromLetters decodes Sinhala letters back into bytes, ignoring whitespace.
func FromLetters(text string) ([]byte, error) {
	symbols := make([]byte, 0, len(text))
	for _, ch := range text {
		if IsSpace(ch) {
			continue
		}
		idx := SymbolIndex(ch)
		if idx < 0 {
			return nil, fmt.Errorf("Sinha alphabet එකට අයිති නැති අකුරක්: %q", ch)
		}
		symbols = append(symbols, byte(idx))
	}
	if len(symbols)%4 != 0 {
		return nil, errors.New("අකුරු ගණන වැරදියි")
	}
	out := make([]byte, 0, len(symbols)/4*3)
	for i := 0; i < len(symbols); i += 4 {
		value := int(symbols[i])<<18 | int(symbols[i+1])<<12 | int(symbols[i+2])<<6 | int(symbols[i+3])
		out = append(out, byte(value>>16), byte(value>>8), byte(value))
	}
	return out, nil
}

// Group inserts spaces every size letters. A non-positive size disables grouping.
func Group(text string, size int) string {
	if size <= 0 {
		return text
	}
	chars := []rune(text)
	if len(chars) <= size {
		return text
	}
	var b strings.Builder
	b.Grow(len(text) + len(chars)/size)
	for i := 0; i < len(chars); i += size {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := i + size
		if end > len(chars) {
			end = len(chars)
		}
		for _, ch := range chars[i:end] {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

// GenerateKey generates a 256-bit key encoded as 44 Sinhala letters.
func GenerateKey(group int) (string, error) {
	key, err := core.RandomBytes(32)
	if err != nil {
		return "", err
	}
	raw := append(append([]byte{}, key...), core.XOF(key, 1, core.DOMKeyCheck)...)
	text, err := ToLetters(raw)
	if err != nil {
		return "", err
	}
	return Group(text, group), nil
}

// ParseKey parses and verifies a 44-letter Sinhala key, returning 32 raw bytes.
func ParseKey(text string) ([]byte, error) {
	raw, err := FromLetters(text)
	if err != nil {
		return nil, err
	}
	if len(raw) != 33 || !core.ConstantTimeEqual(raw[32:], core.XOF(raw[:32], 1, core.DOMKeyCheck)) {
		return nil, errors.New("Key එක වැරදියි (checksum mismatch)")
	}
	out := make([]byte, 32)
	copy(out, raw[:32])
	return out, nil
}
