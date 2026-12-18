package core

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/internal/nfc"
)

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// MustRandomBytes returns n cryptographically random bytes or panics if the
// system random source fails.
func MustRandomBytes(n int) []byte {
	buf, err := RandomBytes(n)
	if err != nil {
		panic(err)
	}
	return buf
}

// BytesOf converts a string (UTF-8 encoded, optionally NFC-normalized) or a
// byte slice to bytes.
func BytesOf(data any, normalize bool) ([]byte, error) {
	switch v := data.(type) {
	case string:
		if normalize {
			v = nfc.Normalize(v)
		}
		return []byte(v), nil
	case []byte:
		return v, nil
	case nil:
		return nil, errors.New("data must be text or bytes")
	default:
		return nil, fmt.Errorf("unsupported data type %T (want string or []byte)", data)
	}
}

// MustBytesOf is BytesOf that panics on unsupported input.
func MustBytesOf(data any, normalize bool) []byte {
	b, err := BytesOf(data, normalize)
	if err != nil {
		panic(err)
	}
	return b
}

// U32BE encodes n as a 4-byte big-endian unsigned integer.
func U32BE(n int) []byte {
	return []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// DecodeUTF8Strict returns an error if data is not valid UTF-8.
func DecodeUTF8Strict(data []byte) (string, error) {
	if !utf8.Valid(data) {
		return "", errors.New("invalid UTF-8")
	}
	return string(data), nil
}

// IsFinite reports whether f is neither NaN nor infinite.
func IsFinite(f float64) bool {
	return !math.IsNaN(f) && !math.IsInf(f, 0)
}

// Padme length bucketing: returns a length in [length, 2*length).
func Padme(length int) int {
	if length < 2 {
		return length
	}
	exponent := 0
	for v := length; v > 1; v >>= 1 {
		exponent++
	}
	significant := 0
	for v := exponent; v > 0; v >>= 1 {
		significant++
	}
	mask := (1 << (exponent - significant)) - 1
	return (length + mask) &^ mask
}

// ConstantTimeEqual compares two byte slices in constant time.
func ConstantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// ConstantTimeEqualStrings compares two strings in constant time.
func ConstantTimeEqualStrings(a, b string) bool {
	return ConstantTimeEqual([]byte(a), []byte(b))
}

// AllZero reports whether every byte in b is zero.
func AllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
