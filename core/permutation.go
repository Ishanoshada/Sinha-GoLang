package core

import (
	"encoding/binary"
	"math/bits"
)

// SinhaPerm 512-bit wide-trail SPN: S-box, Cauchy MDS matrix, and T-tables.

var (
	sbox [256]byte
	mds  [8][8]byte
	t    [8][256]uint64
	rc   [Rounds][8]uint64
)

const (
	permBase = 0xcb
	permC    = 0x9d
)

func rotl8(v byte, k int) byte {
	return (v << k) | (v >> (8 - k))
}

func init() {
	for x := 0; x < 256; x++ {
		var value byte
		inv := GFInv(byte(x))
		for i := 0; i < 8; i++ {
			value |= byte(bits.OnesCount8(rotl8(permBase, i)&inv)&1) << i
		}
		sbox[x] = value ^ permC
	}
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			mds[i][j] = GFInv(byte(i) ^ byte(8+j))
		}
	}
	for r := 0; r < 8; r++ {
		for x := 0; x < 256; x++ {
			var v uint64
			for i := 0; i < 8; i++ {
				v |= uint64(GFMul(mds[i][r], sbox[x])) << (8 * i)
			}
			t[r][x] = v
		}
	}
	for r := 0; r < Rounds; r++ {
		for c := 0; c < 8; c++ {
			var col uint64
			for i := 0; i < 8; i++ {
				v := sbox[(67*r+31*i+8*c+1)&255] ^ gfExp[(r*64+8*c+i)%255]
				col |= uint64(v) << (8 * i)
			}
			rc[r][c] = col
		}
	}
}

// SBox returns a copy of the SinhaPerm S-box.
func SBox() [256]byte { return sbox }

// MDS returns a copy of the 8x8 Cauchy MDS matrix.
func MDS() [8][8]byte { return mds }

// TTable returns the i-th T-table (0..7).
func TTable(i int) [256]uint64 { return t[i] }

// RoundConstants returns a copy of the 12x8 round constants.
func RoundConstants() [Rounds][8]uint64 { return rc }

// Perm applies the 12-round 512-bit permutation to eight 64-bit columns.
func Perm(cols [8]uint64) [8]uint64 {
	var next [8]uint64
	c := cols
	for r := 0; r < Rounds; r++ {
		for out := 0; out < 8; out++ {
			v := rc[r][out]
			for i := 0; i < 8; i++ {
				col := c[(out+i)&7]
				v ^= t[i][byte(col>>(8*i))]
			}
			next[out] = v
		}
		c = next
	}
	return c
}

// PermReference is the readable shift/mask reference form of Perm; tests
// compare the fast implementation against it.
func PermReference(cols [8]uint64) [8]uint64 {
	var next [8]uint64
	c := cols
	for r := 0; r < Rounds; r++ {
		for out := 0; out < 8; out++ {
			v := rc[r][out]
			for i := 0; i < 8; i++ {
				col := c[(out+i)&7]
				v ^= t[i][byte(col>>(8*i))]
			}
			next[out] = v
		}
		c = next
	}
	return c
}

// PermBytes applies the 12-round permutation to a 64-byte little-endian state
// and returns a fresh slice. Only the first 64 bytes of state are used.
func PermBytes(state []byte) []byte {
	out := make([]byte, 64)
	copy(out, state[:64])
	pBytes(out)
	return out
}

func pBytes(state []byte) {
	var cols [8]uint64
	for i := 0; i < 8; i++ {
		cols[i] = binary.LittleEndian.Uint64(state[i*8:])
	}
	cols = Perm(cols)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(state[i*8:], cols[i])
	}
}

// P permutes a 64-byte state in place.
func P(state []byte) {
	pBytes(state[:64])
}

// XORInto XORs data into state starting at offset.
func XORInto(state []byte, offset int, data []byte) {
	for i, b := range data {
		state[offset+i] ^= b
	}
}
