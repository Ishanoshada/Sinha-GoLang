// Package jwt implements Sinhala-JWT: signed (SJWT), encrypted (SJWE) and
// nested tokens built on Sinha's MAC and AEAD.
package jwt

import (
	"errors"
	"fmt"
)

// JWTError is the base class for all Sinhala-JWT errors.
type JWTError struct {
	Msg   string
	cause error
}

func (e *JWTError) Error() string { return e.Msg }
func (e *JWTError) Unwrap() error { return e.cause }

func newJWTError(msg string) *JWTError { return &JWTError{Msg: msg} }

// InvalidKeyError indicates a key is malformed, too weak, or could not be resolved.
type InvalidKeyError struct{ *JWTError }

func (e *InvalidKeyError) Unwrap() error { return e.JWTError }

func newInvalidKeyError(msg string) *InvalidKeyError {
	return &InvalidKeyError{newJWTError(msg)}
}

// InvalidTokenError means the token cannot be trusted.
type InvalidTokenError struct{ *JWTError }

func (e *InvalidTokenError) Unwrap() error { return e.JWTError }

func newInvalidTokenError(msg string) *InvalidTokenError {
	return &InvalidTokenError{newJWTError(msg)}
}

// DecodeError indicates the token is structurally malformed.
type DecodeError struct{ *InvalidTokenError }

func (e *DecodeError) Unwrap() error { return e.InvalidTokenError }

func newDecodeError(msg string) *DecodeError {
	return &DecodeError{newInvalidTokenError(msg)}
}

// UnknownKeyIdError indicates header kid does not match any trusted key.
type UnknownKeyIdError struct{ *InvalidTokenError }

func (e *UnknownKeyIdError) Unwrap() error { return e.InvalidTokenError }

func newUnknownKeyIdError(msg string) *UnknownKeyIdError {
	return &UnknownKeyIdError{newInvalidTokenError(msg)}
}

// UnsupportedAlgorithmError indicates an unacceptable algorithm/type/encoding.
type UnsupportedAlgorithmError struct{ *InvalidTokenError }

func (e *UnsupportedAlgorithmError) Unwrap() error { return e.InvalidTokenError }

func newUnsupportedAlgorithmError(msg string) *UnsupportedAlgorithmError {
	return &UnsupportedAlgorithmError{newInvalidTokenError(msg)}
}

// InvalidSignatureError indicates MAC verification failed.
type InvalidSignatureError struct{ *InvalidTokenError }

func (e *InvalidSignatureError) Unwrap() error { return e.InvalidTokenError }

func newInvalidSignatureError(msg string) *InvalidSignatureError {
	return &InvalidSignatureError{newInvalidTokenError(msg)}
}

// DecryptionError indicates AEAD authentication/decryption failed.
type DecryptionError struct{ *InvalidTokenError }

func (e *DecryptionError) Unwrap() error { return e.InvalidTokenError }

func newDecryptionError(msg string) *DecryptionError {
	return &DecryptionError{newInvalidTokenError(msg)}
}

// InvalidClaimError indicates a registered claim is malformed or fails validation.
type InvalidClaimError struct{ *InvalidTokenError }

func (e *InvalidClaimError) Unwrap() error { return e.InvalidTokenError }

func newInvalidClaimError(msg string) *InvalidClaimError {
	return &InvalidClaimError{newInvalidTokenError(msg)}
}

// MissingClaimError indicates a required claim is absent.
type MissingClaimError struct{ *InvalidClaimError }

func (e *MissingClaimError) Unwrap() error { return e.InvalidClaimError }

func newMissingClaimError(msg string) *MissingClaimError {
	return &MissingClaimError{newInvalidClaimError(msg)}
}

// ExpiredTokenError indicates exp has passed (or max_age exceeded).
type ExpiredTokenError struct{ *InvalidClaimError }

func (e *ExpiredTokenError) Unwrap() error { return e.InvalidClaimError }

func newExpiredTokenError(msg string) *ExpiredTokenError {
	return &ExpiredTokenError{newInvalidClaimError(msg)}
}

// ImmatureTokenError indicates nbf/iat lies in the future.
type ImmatureTokenError struct{ *InvalidClaimError }

func (e *ImmatureTokenError) Unwrap() error { return e.InvalidClaimError }

func newImmatureTokenError(msg string) *ImmatureTokenError {
	return &ImmatureTokenError{newInvalidClaimError(msg)}
}

// InvalidIssuerError indicates iss mismatch.
type InvalidIssuerError struct{ *InvalidClaimError }

func (e *InvalidIssuerError) Unwrap() error { return e.InvalidClaimError }

func newInvalidIssuerError(msg string) *InvalidIssuerError {
	return &InvalidIssuerError{newInvalidClaimError(msg)}
}

// InvalidAudienceError indicates aud mismatch.
type InvalidAudienceError struct{ *InvalidClaimError }

func (e *InvalidAudienceError) Unwrap() error { return e.InvalidClaimError }

func newInvalidAudienceError(msg string) *InvalidAudienceError {
	return &InvalidAudienceError{newInvalidClaimError(msg)}
}

// InvalidSubjectError indicates sub mismatch.
type InvalidSubjectError struct{ *InvalidClaimError }

func (e *InvalidSubjectError) Unwrap() error { return e.InvalidClaimError }

func newInvalidSubjectError(msg string) *InvalidSubjectError {
	return &InvalidSubjectError{newInvalidClaimError(msg)}
}

// RevokedTokenError indicates the token (or its family) was revoked.
type RevokedTokenError struct{ *InvalidTokenError }

func (e *RevokedTokenError) Unwrap() error { return e.InvalidTokenError }

func newRevokedTokenError(msg string) *RevokedTokenError {
	return &RevokedTokenError{newInvalidTokenError(msg)}
}

// ReplayError indicates a one-time token was presented again.
type ReplayError struct{ *RevokedTokenError }

func (e *ReplayError) Unwrap() error { return e.RevokedTokenError }

func newReplayError(msg string) *ReplayError {
	return &ReplayError{newRevokedTokenError(msg)}
}

// KeyNotFoundError is returned by KeyRing when a kid is not present.
type KeyNotFoundError struct{ Kid string }

func (e *KeyNotFoundError) Error() string { return fmt.Sprintf("%q", e.Kid) }

// ErrRevocationListFull is returned when a RevocationList reaches max entries.
var ErrRevocationListFull = errors.New("revocation list is full")

// ErrorName returns the Python-equivalent exception class name for err.
func ErrorName(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.As(err, new(*ReplayError)):
		return "ReplayError"
	case errors.As(err, new(*RevokedTokenError)):
		return "RevokedTokenError"
	case errors.As(err, new(*MissingClaimError)):
		return "MissingClaimError"
	case errors.As(err, new(*ExpiredTokenError)):
		return "ExpiredTokenError"
	case errors.As(err, new(*ImmatureTokenError)):
		return "ImmatureTokenError"
	case errors.As(err, new(*InvalidIssuerError)):
		return "InvalidIssuerError"
	case errors.As(err, new(*InvalidAudienceError)):
		return "InvalidAudienceError"
	case errors.As(err, new(*InvalidSubjectError)):
		return "InvalidSubjectError"
	case errors.As(err, new(*InvalidClaimError)):
		return "InvalidClaimError"
	case errors.As(err, new(*UnknownKeyIdError)):
		return "UnknownKeyIdError"
	case errors.As(err, new(*UnsupportedAlgorithmError)):
		return "UnsupportedAlgorithmError"
	case errors.As(err, new(*InvalidSignatureError)):
		return "InvalidSignatureError"
	case errors.As(err, new(*DecryptionError)):
		return "DecryptionError"
	case errors.As(err, new(*DecodeError)):
		return "DecodeError"
	case errors.As(err, new(*InvalidTokenError)):
		return "InvalidTokenError"
	case errors.As(err, new(*InvalidKeyError)):
		return "InvalidKeyError"
	case errors.As(err, new(*JWTError)):
		return "JWTError"
	default:
		return fmt.Sprintf("%T", err)
	}
}

// PyRepr formats a string like Python's repr() for common single-quoted values.
func PyRepr(s string) string {
	out := "'"
	for _, r := range s {
		switch r {
		case '\\':
			out += `\\`
		case '\'':
			out += `\'`
		case '\n':
			out += `\n`
		case '\r':
			out += `\r`
		case '\t':
			out += `\t`
		default:
			out += string(r)
		}
	}
	return out + "'"
}
