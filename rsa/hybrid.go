package rsa

import (
	"encoding/binary"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

// Hybrid public-key encryption: RSA-OAEP(session key) || nonce || Sinha AEAD
// || tag.

func pkPayloadLen(plaintextLength, keySize int) int {
	payload := 4 + plaintextLength
	if payload < cipher.MinPayload {
		payload = cipher.MinPayload
	}
	padded := core.Padme(payload)
	if padded < cipher.MinPayload {
		padded = cipher.MinPayload
	}
	total := keySize + 16 + padded + core.TagLen
	pad := (3 - total%3) % 3
	return padded + pad
}

// EncryptPK encrypts text/bytes to public; only the matching private key can
// decrypt. Optional group size defaults to 8.
func EncryptPK(plaintext any, public *PublicKey, group ...int) (string, error) {
	g := 8
	if len(group) > 0 {
		g = group[0]
	}
	data, err := messageBytes(plaintext)
	if err != nil {
		return "", err
	}
	sessionKey, err := core.RandomBytes(32)
	if err != nil {
		return "", err
	}
	nonce, err := core.RandomBytes(16)
	if err != nil {
		return "", err
	}
	wrapped, err := rsaEncryptKey(public, sessionKey, []byte(Wire))
	if err != nil {
		return "", err
	}
	payloadLen := pkPayloadLen(len(data), public.Size)
	payload := make([]byte, 4+len(data), payloadLen)
	copy(payload[:4], core.U32BE(len(data)))
	copy(payload[4:], data)
	for len(payload) < payloadLen {
		payload = append(payload, 0)
	}
	ad := make([]byte, 0, len(Wire)+len(wrapped)+len(nonce))
	ad = append(ad, Wire...)
	ad = append(ad, wrapped...)
	ad = append(ad, nonce...)
	ciphertext, tag := cipher.Wrap(sessionKey, nonce, ad, payload, false)
	raw := make([]byte, 0, len(wrapped)+len(nonce)+len(ciphertext)+len(tag))
	raw = append(raw, wrapped...)
	raw = append(raw, nonce...)
	raw = append(raw, ciphertext...)
	raw = append(raw, tag...)
	text, err := encoding.ToLetters(raw)
	if err != nil {
		return "", err
	}
	return encoding.Group(text, g), nil
}

// DecryptPK authenticates and decrypts; every failure returns the same
// SinhaRSAError value ("Decryption fail").
func DecryptPK(text string, private *PrivateKey) ([]byte, error) {
	fail := newRSAError("Decryption fail")
	size := private.Public.Size
	raw, err := encoding.FromLetters(text)
	if err != nil {
		return nil, fail
	}
	if len(raw) < size+16+cipher.MinPayload+core.TagLen {
		return nil, fail
	}
	wrapped := raw[:size]
	nonce := raw[size : size+16]
	ciphertext := raw[size+16 : len(raw)-core.TagLen]
	tag := raw[len(raw)-core.TagLen:]
	sessionKey := rsaDecryptKey(private, wrapped, []byte(Wire))
	bad := sessionKey == nil || len(sessionKey) != 32
	if bad {
		sessionKey, err = core.RandomBytes(32)
		if err != nil {
			return nil, fail
		}
	}
	ad := make([]byte, 0, len(Wire)+len(wrapped)+len(nonce))
	ad = append(ad, Wire...)
	ad = append(ad, wrapped...)
	ad = append(ad, nonce...)
	payload, expected := cipher.Wrap(sessionKey, nonce, ad, ciphertext, true)
	if bad || !core.ConstantTimeEqual(tag, expected) {
		return nil, fail
	}
	length := uint64(binary.BigEndian.Uint32(payload[:4]))
	if 4+length > uint64(len(payload)) || !core.AllZero(payload[4+length:]) ||
		len(raw) != size+16+pkPayloadLen(int(length), size)+core.TagLen {
		return nil, fail
	}
	out := make([]byte, length)
	copy(out, payload[4:4+length])
	return out, nil
}

// DecryptPKString decrypts and decodes the plaintext as strict UTF-8.
func DecryptPKString(text string, private *PrivateKey) (string, error) {
	plaintext, err := DecryptPK(text, private)
	if err != nil {
		return "", err
	}
	return core.DecodeUTF8Strict(plaintext)
}
