package rsa

import (
	"errors"
	"math/big"

	"github.com/Ishanoshada/Sinha-GoLang/core"
)

// RSA-OAEP using the Sinha sponge as hash (domain 11) and mask function
// (domain 12).

func xorBytes(a, b []byte) []byte {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func bigIntToFixed(v *big.Int, size int) []byte {
	b := v.Bytes()
	if len(b) > size {
		return nil
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func oaepEncode(message []byte, k int, label []byte) ([]byte, error) {
	if len(message) > k-2*HLen-2 {
		return nil, errors.New("message too long for OAEP")
	}
	db := make([]byte, 0, k-HLen-1)
	db = append(db, core.XOF(label, HLen, DLabel)...)
	zeros := k - len(message) - 2*HLen - 2
	db = append(db, make([]byte, zeros)...)
	db = append(db, 0x01)
	db = append(db, message...)
	seed, err := core.RandomBytes(HLen)
	if err != nil {
		return nil, err
	}
	maskedDB := xorBytes(db, core.XOF(seed, len(db), DMask))
	maskedSeed := xorBytes(seed, core.XOF(maskedDB, HLen, DMask))
	out := make([]byte, 0, k)
	out = append(out, 0x00)
	out = append(out, maskedSeed...)
	out = append(out, maskedDB...)
	return out, nil
}

// oaepDecode returns the message, or nil. All checks are folded into one flag
// (no early exit).
func oaepDecode(block []byte, label []byte) []byte {
	if len(block) < 1+2*HLen {
		return nil
	}
	first := block[0]
	maskedSeed := block[1 : 1+HLen]
	maskedDB := block[1+HLen:]
	seed := xorBytes(maskedSeed, core.XOF(maskedDB, HLen, DMask))
	db := xorBytes(maskedDB, core.XOF(seed, len(maskedDB), DMask))
	ok := first == 0 && core.ConstantTimeEqual(db[:HLen], core.XOF(label, HLen, DLabel))
	rest := db[HLen:]
	index := 0
	found := false
	for i, b := range rest {
		isOne := b == 1 && !found
		if isOne {
			index = i
		}
		if isOne {
			found = true
		}
		if !found && b != 0 {
			ok = false
		}
	}
	if !found {
		ok = false
	}
	if !ok {
		return nil
	}
	out := make([]byte, len(rest[index+1:]))
	copy(out, rest[index+1:])
	return out
}

func rsaEncryptKey(public *PublicKey, message []byte, label []byte) ([]byte, error) {
	block, err := oaepEncode(message, public.Size, label)
	if err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(block)
	c := new(big.Int).Exp(m, big.NewInt(int64(public.E)), public.N)
	out := bigIntToFixed(c, public.Size)
	if out == nil {
		return nil, errors.New("RSA encryption overflow")
	}
	return out, nil
}

// rsaDecryptKey is the inverse of rsaEncryptKey; returns nil on any failure.
func rsaDecryptKey(private *PrivateKey, ciphertext []byte, label []byte) []byte {
	size := private.Public.Size
	if len(ciphertext) != size {
		return nil
	}
	value := new(big.Int).SetBytes(ciphertext)
	if value.Cmp(private.Public.N) >= 0 {
		return nil
	}
	raw, err := private.Raw(value)
	if err != nil {
		return nil
	}
	block := bigIntToFixed(raw, size)
	if block == nil {
		return nil
	}
	return oaepDecode(block, label)
}
