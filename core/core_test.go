package core

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type katFile struct {
	Perm     []uint64  `json:"perm"`
	HashAbc  string    `json:"hash_abc"`
	HashLong string    `json:"hash_long"`
	Mac      string    `json:"mac"`
	XOF      string    `json:"xof"`
	Wrap0    [2]string `json:"wrap0"`
	Wrap1    [2]string `json:"wrap1"`
	Wrap15   [2]string `json:"wrap15"`
	Wrap16   [2]string `json:"wrap16"`
	Wrap17   [2]string `json:"wrap17"`
	Wrap64   [2]string `json:"wrap64"`
	Wrap100  [2]string `json:"wrap100"`
}

func loadKAT(t *testing.T) katFile {
	t.Helper()
	raw, err := os.ReadFile("../testdata/core_kat.json")
	if err != nil {
		t.Fatalf("read KAT: %v", err)
	}
	var kat katFile
	if err := json.Unmarshal(raw, &kat); err != nil {
		t.Fatalf("parse KAT: %v", err)
	}
	return kat
}

func TestConstantsAndGFAxioms(t *testing.T) {
	if Rounds != 12 || Rate != 16 || TagLen != 16 {
		t.Fatalf("unexpected constants: rounds=%d rate=%d tag=%d", Rounds, Rate, TagLen)
	}
	if M64 != ^uint64(0) {
		t.Fatalf("M64 mismatch")
	}
	if len(SBox()) != 256 || len(MDS()) != 8 {
		t.Fatalf("table sizes")
	}
	if GFInv(0) != 0 {
		t.Fatalf("ginv(0)")
	}
	for a := 1; a < 256; a++ {
		inv := GFInv(byte(a))
		if GFMul(byte(a), inv) != 1 || GFMul(inv, byte(a)) != 1 {
			t.Fatalf("inverse failed for %d", a)
		}
		if GFMul(byte(a), 0) != 0 || GFMul(byte(a), 1) != byte(a) {
			t.Fatalf("identity failed for %d", a)
		}
	}
	if GFMul(0x57, 0x83) != GFMul(0x83, 0x57) {
		t.Fatalf("commutativity")
	}
}

func TestPermKATAndReference(t *testing.T) {
	kat := loadKAT(t)
	cols := [8]uint64{}
	for i := range cols {
		cols[i] = uint64(0x0123456789ABCDEF) * uint64(i+1)
	}
	got := Perm(cols)
	for i := range got {
		if got[i] != kat.Perm[i] {
			t.Fatalf("perm[%d] = %d want %d", i, got[i], kat.Perm[i])
		}
	}
	// Deterministic pseudo-random check that reference matches the fast path.
	state := uint64(0x123456789abcdef0)
	for trial := 0; trial < 500; trial++ {
		var c [8]uint64
		for i := range c {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			c[i] = state
		}
		fast := Perm(c)
		ref := PermReference(c)
		if fast != ref {
			t.Fatalf("reference mismatch at trial %d: %v vs %v", trial, fast, ref)
		}
	}
}

func TestPermutationAvalanche(t *testing.T) {
	state := uint64(1234)
	next := func() uint64 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return state
	}
	seen := map[[8]uint64]bool{}
	for i := 0; i < 500; i++ {
		var c [8]uint64
		for j := range c {
			c[j] = next()
		}
		out := Perm(c)
		if seen[out] {
			t.Fatalf("permutation collision")
		}
		seen[out] = true
	}
	// Byte-level avalanche.
	totalFlips := 0
	trials := 48
	for i := 0; i < trials; i++ {
		buf := make([]byte, 64)
		for j := range buf {
			buf[j] = byte(next())
		}
		// Direct 64-byte permutation via xor into state.
		var st1, st2 [64]byte
		copy(st1[:], buf)
		copy(st2[:], buf)
		bit := int(next() % 512)
		st2[bit>>3] ^= 1 << (bit & 7)
		P(st1[:])
		P(st2[:])
		for j := 0; j < 64; j++ {
			d := st1[j] ^ st2[j]
			for d != 0 {
				totalFlips++
				d &= d - 1
			}
		}
	}
	avg := float64(totalFlips) / float64(trials)
	if avg < 240 || avg > 272 {
		t.Fatalf("avalanche avg %.1f outside 240..272", avg)
	}
}

func TestXOFKAT(t *testing.T) {
	kat := loadKAT(t)
	input := bytes.Repeat([]byte("x"), 37)
	got := hex.EncodeToString(XOF(input, 70, 12))
	if got != kat.XOF {
		t.Fatalf("xof = %s want %s", got, kat.XOF)
	}
	if len(XOF(nil, 0, DOMHash)) != 0 {
		t.Fatalf("zero-length xof")
	}
	if !bytes.Equal(XOF([]byte("t"), 32, DOMHash), XOF([]byte("t"), 32, DOMHash)) {
		t.Fatalf("determinism")
	}
	if bytes.Equal(XOF([]byte("x"), 32, DOMHash), XOF([]byte("x"), 32, DOMMac)) {
		t.Fatalf("domain separation")
	}
	if bytes.Equal(XOF([]byte("a"), 32, DOMHash), XOF([]byte("a\x00"), 32, DOMHash)) {
		t.Fatalf("padding separation")
	}
}

func TestXORInto(t *testing.T) {
	st := make([]byte, 64)
	for i := range st {
		st[i] = byte(i)
	}
	ref := append([]byte(nil), st...)
	for _, tc := range []struct {
		off  int
		data []byte
	}{
		{0, nil}, {0, []byte{0xff}}, {5, bytes.Repeat([]byte("abc"), 5)}, {48, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
	} {
		XORInto(st, tc.off, tc.data)
		for i, b := range tc.data {
			ref[tc.off+i] ^= b
		}
		if !bytes.Equal(st, ref) {
			t.Fatalf("xor_into mismatch for off=%d", tc.off)
		}
	}
}

func TestPadmeBasic(t *testing.T) {
	if Padme(0) != 0 || Padme(1) != 1 {
		t.Fatalf("small padme")
	}
	for _, n := range []int{2, 3, 4, 5, 9, 16, 17, 50, 64, 65, 100, 127, 128, 129, 1000} {
		p := Padme(n)
		if p < n {
			t.Fatalf("Padme(%d)=%d smaller", n, p)
		}
		if p > n*2 && n > 2 {
			t.Fatalf("Padme(%d)=%d too large", n, p)
		}
	}
}

func TestBytestoLettersAndDecodeUTF8(t *testing.T) {
	if _, err := DecodeUTF8Strict([]byte{0xff, 0xfe}); err == nil {
		t.Fatalf("invalid utf8 accepted")
	}
	if _, err := BytesOf(12, false); err == nil {
		t.Fatalf("unsupported type accepted")
	}
	if !bytes.Equal(U32BE(7), []byte{0, 0, 0, 7}) {
		t.Fatalf("U32BE")
	}
}
