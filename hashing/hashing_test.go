package hashing

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Ishanoshada/Sinha-GoLang/core"
)

type kat struct {
	HashAbc  string `json:"hash_abc"`
	HashLong string `json:"hash_long"`
	Mac      string `json:"mac"`
}

func loadKAT(t *testing.T) kat {
	t.Helper()
	raw, err := os.ReadFile("../testdata/core_kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var k kat
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestHashKATAndStreaming(t *testing.T) {
	k := loadKAT(t)
	got, err := Hash("abc", 43, 0, true)
	if err != nil || got != k.HashAbc {
		t.Fatalf("hash abc = %q, %v; want %q", got, err, k.HashAbc)
	}
	longText := strings.Repeat("\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf", 40)
	got, err = Hash(longText, 43, 0, true)
	if err != nil || got != k.HashLong {
		t.Fatalf("hash long = %q, %v; want %q", got, err, k.HashLong)
	}

	h1, err := NewSinhaHash([]byte("hello "), core.DOMHash, true)
	if err != nil {
		t.Fatal(err)
	}
	h2 := h1.Copy()
	if _, err := h1.Update([]byte("world")); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.Update([]byte("planet")); err != nil {
		t.Fatal(err)
	}
	d1, _ := h1.Digest(32)
	d2, _ := h2.Digest(32)
	if bytes.Equal(d1, d2) {
		t.Fatalf("copy not independent")
	}
	if d, _ := h1.Digest(64); len(d) != 64 {
		t.Fatalf("digest length")
	}
	letters, err := h1.Letters(43, 0)
	want, _ := Hash("hello world", 43, 0, true)
	if err != nil || letters != want {
		t.Fatalf("letters = %q want %q err %v", letters, want, err)
	}

	stream, _ := NewSinhaHash(nil, core.DOMHash, true)
	for _, ch := range "hello" {
		if _, err := stream.Update(string(ch)); err != nil {
			t.Fatal(err)
		}
	}
	gotLetters, _ := stream.Letters(43, 0)
	want, _ = Hash("hello", 43, 0, true)
	if gotLetters != want {
		t.Fatalf("streaming mismatch")
	}

	// NFC normalization.
	nfd := "e\u0301"
	nfc := "\u00e9"
	a, _ := Hash(nfd, 43, 0, true)
	b, _ := Hash(nfc, 43, 0, true)
	if a != b {
		t.Fatalf("NFC normalization failed")
	}
	c, _ := Hash(nfd, 43, 0, false)
	d, _ := Hash(nfc, 43, 0, false)
	if c == d {
		t.Fatalf("normalize=false should differ")
	}

	if out, _ := Hash("abc", 16, 4, true); len(strings.Split(out, " ")) != 4 {
		t.Fatalf("grouping failed: %q", out)
	}
}

func TestMACKATAndVerify(t *testing.T) {
	k := loadKAT(t)
	got, err := MAC(bytes.Repeat([]byte("k"), 32), bytes.Repeat([]byte("data"), 50), 24)
	if err != nil || got != k.Mac {
		t.Fatalf("mac = %q, %v; want %q", got, err, k.Mac)
	}
	tag, err := MAC("k", "msg", 22)
	if err != nil || len([]rune(tag)) != 22 {
		t.Fatalf("mac letters = %q, %v", tag, err)
	}
	tagRunes := []rune(tag)
	ok, err := MACVerify("k", "msg", tag, 22)
	if err != nil || !ok {
		t.Fatalf("verify failed")
	}
	ok, _ = MACVerify("k", "msg", string(tagRunes[:len(tagRunes)-1]), 22)
	if ok {
		t.Fatalf("truncated tag verified")
	}
	ok, _ = MACVerify("k2", "msg", tag, 22)
	if ok {
		t.Fatalf("wrong key verified")
	}
	ok, _ = MACVerify("k", "other", tag, 22)
	if ok {
		t.Fatalf("wrong message verified")
	}
	// Message is NFC-normalized by MAC.
	t1, _ := MAC("k", "e\u0301", 22)
	t2, _ := MAC("k", "\u00e9", 22)
	if t1 != t2 {
		t.Fatalf("MAC message not normalized")
	}
}

func TestFingerprint(t *testing.T) {
	fp, err := Fingerprint("ishan", 8)
	if err != nil || len([]rune(fp)) != 8 {
		t.Fatalf("fingerprint = %q err=%v", fp, err)
	}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		v, _ := Fingerprint("user"+itoa(i), 43)
		if seen[v] {
			t.Fatalf("fingerprint collision")
		}
		seen[v] = true
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func TestRollingVectorsAndSearch(t *testing.T) {
	if P61 != (1<<61)-1 {
		t.Fatalf("P61")
	}
	r1, err := NewSinhaRoll("fixed", true)
	if err != nil {
		t.Fatal(err)
	}
	r2, _ := NewSinhaRoll("fixed", true)
	if r1.Base() != 870279889253966166 || r2.Base() != r1.Base() {
		t.Fatalf("base = %d want 870279889253966166", r1.Base())
	}
	h1, err := r1.Hash("item")
	if err != nil || h1 != 2305448086213848279 {
		t.Fatalf("hash item = %d err=%v", h1, err)
	}
	hBytes, _ := r1.Hash([]byte("item"))
	if hBytes != h1 {
		t.Fatalf("bytes hash mismatch")
	}
	bucket, _ := r1.Bucket("item", 128)
	if bucket != 29 || BucketOf(h1, 128) != 29 {
		t.Fatalf("bucket = %d want 29 (of=%d)", bucket, BucketOf(h1, 128))
	}
	if got := r1.FindAll("abababa", "aba"); !reflect.DeepEqual(got, []int{0, 2, 4}) {
		t.Fatalf("find_all = %v", got)
	}
	if got := r1.FindAll("aaaa", "aa"); !reflect.DeepEqual(got, []int{0, 1, 2}) {
		t.Fatalf("find_all overlapping = %v", got)
	}
	if got := r1.FindAll("abc", ""); len(got) != 0 {
		t.Fatalf("empty pattern")
	}
	if got := r1.FindAll("abc", "abcd"); len(got) != 0 {
		t.Fatalf("long pattern")
	}
	seen := map[uint64]bool{}
	for i := 0; i < 5000; i++ {
		v, _ := r1.Hash("item" + itoa(i))
		if seen[v] {
			t.Fatalf("rolling collision at %d", i)
		}
		seen[v] = true
	}
	rr, _ := NewSinhaRoll(nil, true)
	b, _ := rr.Bucket("item", 64)
	if b < 0 || b >= 64 {
		t.Fatalf("random bucket out of range")
	}
	// NFC normalization for strings.
	a, _ := r1.Hash("e\u0301")
	c, _ := r1.Hash("\u00e9")
	if a != c {
		t.Fatalf("rolling NFC mismatch")
	}
	rn, _ := NewSinhaRoll("fixed", false)
	a, _ = rn.Hash("e\u0301")
	c, _ = rn.Hash("\u00e9")
	if a == c {
		t.Fatalf("rolling normalize=false should differ")
	}
}
