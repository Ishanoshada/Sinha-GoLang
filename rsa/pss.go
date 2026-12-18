package rsa

import (
	"fmt"
	"math/big"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

// RSA-PSS signatures using the Sinha sponge (hash dom 13, H dom 14, mask dom
// 12).

func messageBytes(message any) ([]byte, error) {
	switch v := message.(type) {
	case string:
		return []byte(v), nil
	case []byte:
		return v, nil
	default:
		return nil, fmt.Errorf("message must be text or bytes, got %T", message)
	}
}

func messageHash(message any) ([]byte, error) {
	data, err := messageBytes(message)
	if err != nil {
		return nil, err
	}
	return core.XOF(data, HLen, DMsg), nil
}

// Sign signs message (text or bytes) and returns the signature as Sinhala
// letters. Optional group size defaults to 8.
func Sign(message any, private *PrivateKey, group ...int) (string, error) {
	g := 8
	if len(group) > 0 {
		g = group[0]
	}
	public := private.Public
	emLen := public.Size
	if emLen < SaltLen+HLen+2 {
		return "", newRSAError("key too small for PSS")
	}
	mh, err := messageHash(message)
	if err != nil {
		return "", err
	}
	salt, err := core.RandomBytes(SaltLen)
	if err != nil {
		return "", err
	}
	hInput := make([]byte, 0, 8+HLen+SaltLen)
	hInput = append(hInput, make([]byte, 8)...)
	hInput = append(hInput, mh...)
	hInput = append(hInput, salt...)
	h := core.XOF(hInput, HLen, DPSS)
	db := make([]byte, 0, emLen-HLen-1)
	db = append(db, make([]byte, emLen-SaltLen-HLen-2)...)
	db = append(db, 0x01)
	db = append(db, salt...)
	masked := xorBytes(db, core.XOF(h, len(db), DMask))
	masked[0] &= 0x7F
	block := make([]byte, 0, emLen)
	block = append(block, masked...)
	block = append(block, h...)
	block = append(block, 0xbc)
	sigInt, err := private.Raw(new(big.Int).SetBytes(block))
	if err != nil {
		return "", err
	}
	sig := bigIntToFixed(sigInt, public.Size)
	if sig == nil {
		return "", newRSAError("signature overflow")
	}
	for len(sig)%3 != 0 {
		sig = append(sig, 0)
	}
	text, err := encoding.ToLetters(sig)
	if err != nil {
		return "", err
	}
	return encoding.Group(text, g), nil
}

// Verify returns true or false; it never panics on malformed input.
func Verify(message any, signature string, public *PublicKey) (valid bool) {
	defer func() {
		if recover() != nil {
			valid = false
		}
	}()
	raw, err := encoding.FromLetters(signature)
	if err != nil {
		return false
	}
	k := public.Size
	if k < SaltLen+HLen+2 {
		return false
	}
	paddedLen := k + (3-k%3)%3
	if len(raw) != paddedLen || !core.AllZero(raw[k:]) {
		return false
	}
	value := new(big.Int).SetBytes(raw[:k])
	if value.Cmp(public.N) >= 0 {
		return false
	}
	blockInt := new(big.Int).Exp(value, big.NewInt(int64(public.E)), public.N)
	block := bigIntToFixed(blockInt, k)
	if block == nil || block[k-1] != 0xbc || block[0]&0x80 != 0 {
		return false
	}
	masked := block[:k-HLen-1]
	h := block[k-HLen-1 : k-1]
	db := xorBytes(masked, core.XOF(h, len(masked), DMask))
	db[0] &= 0x7F
	zeros := k - SaltLen - HLen - 2
	if !core.AllZero(db[:zeros]) || db[zeros] != 1 {
		return false
	}
	salt := db[zeros+1:]
	mh, err := messageHash(message)
	if err != nil {
		return false
	}
	input := make([]byte, 0, 8+HLen+len(salt))
	input = append(input, make([]byte, 8)...)
	input = append(input, mh...)
	input = append(input, salt...)
	return core.ConstantTimeEqual(h, core.XOF(input, HLen, DPSS))
}
