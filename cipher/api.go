// Package cipher implements the public Sinha authenticated-encryption API and
// SinhaCipher convenience type.
package cipher

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

// Config configures Encrypt/Decrypt. Use DefaultConfig() for Python's
// defaults (logn=20, passes=1, group=8), then override fields as needed.
type Config struct {
	Password      *string
	Key           *string
	Logn          int
	Passes        int
	Group         int
	AllowWeak     bool
	UnsafeLowCost bool
}

// DefaultConfig returns the reference defaults: logn=20, passes=1, group=8.
func DefaultConfig() Config {
	return Config{Logn: kdf.MinLogn, Passes: 1, Group: 8}
}

func applyCostDefaults(cfg *Config) {
	if cfg.Password != nil {
		if cfg.Logn == 0 {
			cfg.Logn = kdf.MinLogn
		}
		if cfg.Passes == 0 {
			cfg.Passes = 1
		}
	}
}

func inputBytes(plaintext any) ([]byte, error) {
	switch v := plaintext.(type) {
	case string:
		return []byte(v), nil
	case []byte:
		return v, nil
	default:
		return nil, fmt.Errorf("plaintext must be text or bytes, got %T", plaintext)
	}
}

// Encrypt encrypts text or bytes, returning a grouped Sinhala-letter ciphertext.
func Encrypt(plaintext any, cfg Config) (string, error) {
	applyCostDefaults(&cfg)
	if err := CheckCost(cfg.Password, cfg.Logn, cfg.Passes, cfg.UnsafeLowCost); err != nil {
		return "", err
	}
	data, err := inputBytes(plaintext)
	if err != nil {
		return "", err
	}
	salt, err := core.RandomBytes(16)
	if err != nil {
		return "", err
	}
	nonce, err := core.RandomBytes(16)
	if err != nil {
		return "", err
	}
	secret, err := Secret(cfg.Password, cfg.Key, salt, cfg.Logn, cfg.Passes, true, cfg.AllowWeak)
	if err != nil {
		return "", err
	}
	payloadLen := PayloadLen(len(data))
	payload := make([]byte, 4+len(data), payloadLen)
	copy(payload[:4], core.U32BE(len(data)))
	copy(payload[4:], data)
	for len(payload) < payloadLen {
		payload = append(payload, 0)
	}
	ct, tag := Wrap(secret, nonce, AD(cfg.Password, cfg.Key, cfg.Logn, cfg.Passes, salt, nonce), payload, false)
	raw := make([]byte, 0, 16+16+len(ct)+16)
	raw = append(raw, salt...)
	raw = append(raw, nonce...)
	raw = append(raw, ct...)
	raw = append(raw, tag...)
	text, err := encoding.ToLetters(raw)
	if err != nil {
		return "", err
	}
	return encoding.Group(text, cfg.Group), nil
}

// Decrypt authenticates and decrypts a Sinhala-letter ciphertext, returning
// the raw plaintext bytes.
func Decrypt(text string, cfg Config) ([]byte, error) {
	applyCostDefaults(&cfg)
	if err := CheckCost(cfg.Password, cfg.Logn, cfg.Passes, cfg.UnsafeLowCost); err != nil {
		return nil, err
	}
	raw, err := encoding.FromLetters(text)
	if err != nil {
		return nil, err
	}
	if len(raw) < 48+MinPayload {
		return nil, errors.New("Sinha ciphertext එකක් නොවේ (දිග)")
	}
	salt := raw[:16]
	nonce := raw[16:32]
	ciphertext := raw[32 : len(raw)-core.TagLen]
	tag := raw[len(raw)-core.TagLen:]
	secret, err := Secret(cfg.Password, cfg.Key, salt, cfg.Logn, cfg.Passes, false, true)
	if err != nil {
		return nil, err
	}
	payload, expectedTag := Wrap(secret, nonce, AD(cfg.Password, cfg.Key, cfg.Logn, cfg.Passes, salt, nonce), ciphertext, true)
	if !core.ConstantTimeEqual(tag, expectedTag) {
		return nil, errors.New("Decryption fail - password/key/cost වැරදියි හෝ data වෙනස් කර ඇත")
	}
	size := uint64(binary.BigEndian.Uint32(payload[:4]))
	if 4+size > uint64(len(payload)) || !core.AllZero(payload[4+size:]) || len(raw) != 48+PayloadLen(int(size)) {
		return nil, errors.New("Decryption fail - payload format වැරදියි")
	}
	plaintext := make([]byte, size)
	copy(plaintext, payload[4:4+size])
	return plaintext, nil
}

// DecryptString decrypts and decodes the plaintext as strict UTF-8.
func DecryptString(text string, cfg Config) (string, error) {
	plaintext, err := Decrypt(text, cfg)
	if err != nil {
		return "", err
	}
	return core.DecodeUTF8Strict(plaintext)
}

// SinhaCipher reuses the same password/key configuration across calls.
type SinhaCipher struct {
	Password      *string
	Key           *string
	Logn          int
	Passes        int
	AllowWeak     bool
	UnsafeLowCost bool
}

// NewSinhaCipher creates a SinhaCipher; a nil cfg uses default costs
// (logn=20, passes=1).
func NewSinhaCipher(password *string, cfg *Config) *SinhaCipher {
	c := &SinhaCipher{Password: password, Logn: kdf.MinLogn, Passes: 1}
	if cfg != nil {
		c.Key = cfg.Key
		c.Logn = cfg.Logn
		c.Passes = cfg.Passes
		c.AllowWeak = cfg.AllowWeak
		c.UnsafeLowCost = cfg.UnsafeLowCost
	}
	if c.Password != nil {
		if c.Logn == 0 {
			c.Logn = kdf.MinLogn
		}
		if c.Passes == 0 {
			c.Passes = 1
		}
	}
	return c
}

// Encrypt encrypts plaintext using this cipher's credentials. The optional
// group size defaults to 8.
func (c *SinhaCipher) Encrypt(plaintext any, group ...int) (string, error) {
	g := 8
	if len(group) > 0 {
		g = group[0]
	}
	return Encrypt(plaintext, Config{
		Password: c.Password, Key: c.Key, Logn: c.Logn, Passes: c.Passes,
		Group: g, AllowWeak: c.AllowWeak, UnsafeLowCost: c.UnsafeLowCost,
	})
}

// EncryptDefault encrypts using the default group size of 8.
func (c *SinhaCipher) EncryptDefault(plaintext any) (string, error) {
	return c.Encrypt(plaintext, 8)
}

// Decrypt decrypts ciphertext and returns raw bytes.
func (c *SinhaCipher) Decrypt(ciphertext string) ([]byte, error) {
	return Decrypt(ciphertext, Config{
		Password: c.Password, Key: c.Key, Logn: c.Logn, Passes: c.Passes,
		UnsafeLowCost: c.UnsafeLowCost,
	})
}

// DecryptString decrypts ciphertext and returns a UTF-8 string.
func (c *SinhaCipher) DecryptString(ciphertext string) (string, error) {
	return DecryptString(ciphertext, Config{
		Password: c.Password, Key: c.Key, Logn: c.Logn, Passes: c.Passes,
		UnsafeLowCost: c.UnsafeLowCost,
	})
}

// TrimSpace is a small helper for callers loading keys/ciphertexts from files.
func TrimSpace(s string) string { return strings.TrimSpace(s) }
