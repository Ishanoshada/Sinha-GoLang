// Package rsa implements SinhaRSA: RSA-OAEP hybrid encryption and RSA-PSS
// signatures over the Sinha sponge, with Sinhala-letter key import/export.
//
// Research prototype. Custom composition, no independent review, and Go big.Int
// arithmetic is not constant-time. Use a vetted library for real secrets.
package rsa

import (
	"fmt"

	"github.com/Ishanoshada/Sinha-GoLang/core"
)

// Sponge domains for SinhaRSA. Existing package domains: 4 key checksum,
// 5/6/7 KDF, 8 hash, 9 MAC, 10 roll, 11..15 RSA.
const (
	DLabel      = core.DOMRSALabel
	DMask       = core.DOMRSAMask
	DMsg        = core.DOMRSAMsg
	DPSS        = core.DOMRSAPSS
	DKeyChk     = core.DOMRSAKeyChk
	HLen        = 32
	SaltLen     = 32
	E           = 65537
	MinBits     = 2048
	HardMinBits = 1024
	Wire        = "SINHA-PK1"
)

// SinhaRSAError is the single uniform error for every decrypt/verify failure.
type SinhaRSAError struct {
	Msg string
}

func (e *SinhaRSAError) Error() string { return e.Msg }

func newRSAError(msg string) error { return &SinhaRSAError{Msg: msg} }

func errorf(format string, args ...any) error {
	return &SinhaRSAError{Msg: fmt.Sprintf(format, args...)}
}
