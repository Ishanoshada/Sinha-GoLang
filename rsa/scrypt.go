package rsa

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
)

// Stdlib-only scrypt (RFC 7914) so the package keeps zero external modules.

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		mac.Write(buf)
		u := mac.Sum(nil)
		t := make([]byte, hashLen)
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func rotl32(v uint32, n uint) uint32 {
	return bits.RotateLeft32(v, int(n))
}

func salsa208(out *[16]uint32, in *[16]uint32) {
	x := *in
	for i := 0; i < 4; i++ {
		x[4] ^= rotl32(x[0]+x[12], 7)
		x[8] ^= rotl32(x[4]+x[0], 9)
		x[12] ^= rotl32(x[8]+x[4], 13)
		x[0] ^= rotl32(x[12]+x[8], 18)
		x[9] ^= rotl32(x[5]+x[1], 7)
		x[13] ^= rotl32(x[9]+x[5], 9)
		x[1] ^= rotl32(x[13]+x[9], 13)
		x[5] ^= rotl32(x[1]+x[13], 18)
		x[14] ^= rotl32(x[10]+x[6], 7)
		x[2] ^= rotl32(x[14]+x[10], 9)
		x[6] ^= rotl32(x[2]+x[14], 13)
		x[10] ^= rotl32(x[6]+x[2], 18)
		x[3] ^= rotl32(x[15]+x[11], 7)
		x[7] ^= rotl32(x[3]+x[15], 9)
		x[11] ^= rotl32(x[7]+x[3], 13)
		x[15] ^= rotl32(x[11]+x[7], 18)

		x[1] ^= rotl32(x[0]+x[3], 7)
		x[2] ^= rotl32(x[1]+x[0], 9)
		x[3] ^= rotl32(x[2]+x[1], 13)
		x[0] ^= rotl32(x[3]+x[2], 18)
		x[6] ^= rotl32(x[5]+x[4], 7)
		x[7] ^= rotl32(x[6]+x[5], 9)
		x[4] ^= rotl32(x[7]+x[6], 13)
		x[5] ^= rotl32(x[4]+x[7], 18)
		x[11] ^= rotl32(x[10]+x[9], 7)
		x[8] ^= rotl32(x[11]+x[10], 9)
		x[9] ^= rotl32(x[8]+x[11], 13)
		x[10] ^= rotl32(x[9]+x[8], 18)
		x[12] ^= rotl32(x[15]+x[14], 7)
		x[13] ^= rotl32(x[12]+x[15], 9)
		x[14] ^= rotl32(x[13]+x[12], 13)
		x[15] ^= rotl32(x[14]+x[13], 18)
	}
	for i := 0; i < 16; i++ {
		out[i] = x[i] + in[i]
	}
}

func blockMix(src, dst []byte, r int) {
	var x [16]uint32
	last := src[(2*r-1)*64:]
	for i := 0; i < 16; i++ {
		x[i] = binary.LittleEndian.Uint32(last[i*4:])
	}
	for i := 0; i < 2*r; i++ {
		block := src[i*64:]
		for j := 0; j < 16; j++ {
			x[j] ^= binary.LittleEndian.Uint32(block[j*4:])
		}
		salsa208(&x, &x)
		pos := i / 2
		if i%2 == 1 {
			pos = r + i/2
		}
		outBlock := dst[pos*64:]
		for j := 0; j < 16; j++ {
			binary.LittleEndian.PutUint32(outBlock[j*4:], x[j])
		}
	}
}

func smix(b []byte, n, r int) {
	blockLen := 128 * r
	x := make([]byte, blockLen)
	y := make([]byte, blockLen)
	copy(x, b)
	v := make([]byte, n*blockLen)
	for i := 0; i < n; i++ {
		copy(v[i*blockLen:], x)
		blockMix(x, y, r)
		x, y = y, x
	}
	for i := 0; i < n; i++ {
		j := int(binary.LittleEndian.Uint64(x[(2*r-1)*64:]) & uint64(n-1))
		vj := v[j*blockLen : (j+1)*blockLen]
		for k := range x {
			x[k] ^= vj[k]
		}
		blockMix(x, y, r)
		x, y = y, x
	}
	copy(b, x)
}

// scrypt derives a key using scrypt with N=2^logN, r=8, p=1.
func scryptKey(password, salt []byte, logN, r, p, keyLen int) ([]byte, error) {
	if logN < 1 || logN > 30 {
		return nil, errors.New("invalid scrypt logN")
	}
	n := 1 << logN
	if r <= 0 || p <= 0 {
		return nil, errors.New("invalid scrypt parameters")
	}
	blockLen := 128 * r
	b := pbkdf2SHA256(password, salt, 1, p*blockLen)
	for i := 0; i < p; i++ {
		smix(b[i*blockLen:(i+1)*blockLen], n, r)
	}
	return pbkdf2SHA256(password, b, 1, keyLen), nil
}
