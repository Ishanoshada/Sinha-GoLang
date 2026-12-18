package encoding

import (
	"bytes"
	"strings"
	"testing"
)

func TestAlphabetUniqueAndComplete(t *testing.T) {
	if len(Alphabet) != 64 {
		t.Fatalf("alphabet length = %d, want 64", len(Alphabet))
	}
	seen := map[rune]bool{}
	for _, r := range Alphabet {
		if seen[r] {
			t.Fatalf("duplicate rune %U", r)
		}
		seen[r] = true
	}
	for i, r := range Alphabet {
		if got := SymbolIndex(r); got != i {
			t.Fatalf("SymbolIndex(%U) = %d, want %d", r, got, i)
		}
	}
	if SymbolIndex('a') != -1 || SymbolIndex('\u0DCA') != -1 {
		t.Fatal("non-alphabet rune mapped")
	}
}

func TestLettersRoundTrip(t *testing.T) {
	for n := 0; n <= 60; n++ {
		data := make([]byte, n*3)
		for i := range data {
			data[i] = byte(i*37 + n)
		}
		text, err := ToLetters(data)
		if err != nil {
			t.Fatal(err)
		}
		got, err := FromLetters(text)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("round-trip mismatch for %d bytes", len(data))
		}
	}
	if _, err := ToLetters([]byte("ab")); err == nil {
		t.Fatal("expected error for non-multiple-of-3 input")
	}
}

func TestFromLettersStrictnessAndWhitespace(t *testing.T) {
	raw := []byte{0, 1, 2, 3, 4, 5, 255, 128, 64}
	text, err := ToLetters(raw)
	if err != nil {
		t.Fatal(err)
	}
	runes := []rune(text)
	spaced := string(runes[:1]) + " \n\t" + string(runes[1:2]) + "\u00a0" + string(runes[2:])
	got, err := FromLetters(spaced)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("whitespace not ignored")
	}
	if _, err := FromLetters("abc"); err == nil {
		t.Fatal("expected error for non-Sinhala letters")
	}
	if _, err := FromLetters(string(Alphabet[:3])); err == nil {
		t.Fatal("expected error for rune count not divisible by 4")
	}
}

func TestGroup(t *testing.T) {
	text := string(Alphabet[:10])
	if got := Group(text, 4); got != string(Alphabet[:4])+" "+string(Alphabet[4:8])+" "+string(Alphabet[8:10]) {
		t.Fatalf("Group(_, 4) = %q", got)
	}
	if got := Group(text, 0); got != text {
		t.Fatal("Group(_, 0) should not group")
	}
	if got := Group(text, 20); got != text {
		t.Fatal("Group should leave short text unchanged")
	}
}

func TestGenerateKeyAndParseKey(t *testing.T) {
	k11, err := GenerateKey(11)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(k11, " ")
	if len(parts) != 4 {
		t.Fatalf("group=11 produced %d parts", len(parts))
	}
	if got := len([]rune(strings.ReplaceAll(k11, " ", ""))); got != 44 {
		t.Fatalf("key length = %d, want 44", got)
	}
	k0, err := GenerateKey(0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(k0, " ") || len([]rune(k0)) != 44 {
		t.Fatalf("group=0 key unexpected: %q", k0)
	}
	raw, err := ParseKey(k11)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32 {
		t.Fatalf("ParseKey returned %d bytes", len(raw))
	}
	// Corrupt the checksum byte -> must fail.
	bad := []rune(strings.ReplaceAll(k11, " ", ""))
	bad[len(bad)-1] = Alphabet[(SymbolIndex(bad[len(bad)-1])+1)%64]
	if _, err := ParseKey(string(bad)); err == nil {
		t.Fatal("expected checksum mismatch")
	}
	// Wrong key length (too short after decoding).
	if _, err := ParseKey(string(Alphabet[:40])); err == nil {
		t.Fatal("expected error for wrong key length")
	}
}

func TestCheckCodes(t *testing.T) {
	demo := "\u0D9A\u0D9B\u0D9C\u0D9D\u0D9E\u0D85\u0D86"
	chk, err := CheckLetters(demo)
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(chk)) != 2 {
		t.Fatalf("check length = %d", len([]rune(chk)))
	}
	coded, err := WithCheck(demo)
	if err != nil {
		t.Fatal(err)
	}
	if coded != demo+chk {
		t.Fatalf("WithCheck = %q", coded)
	}
	ok, err := VerifyCheck(coded)
	if err != nil || !ok {
		t.Fatalf("VerifyCheck(coded) = %v, %v", ok, err)
	}
	if fixed, status, err := CorrectCheck(coded); err != nil || fixed != coded || status != "ok" {
		t.Fatalf("CorrectCheck(coded) = %q, %q, %v", fixed, status, err)
	}

	codedRunes := []rune(coded)
	demoRunes := []rune(coded)
	flip := func(i int) string {
		cp := append([]rune(nil), demoRunes...)
		idx := SymbolIndex(cp[i])
		cp[i] = Alphabet[(idx+1)%64]
		return string(cp)
	}
	if fixed, status, _ := CorrectCheck(flip(len(demoRunes) - 2)); fixed != coded || status != "corrected@check0" {
		t.Fatalf("check0 correction: %q, %q", fixed, status)
	}
	if fixed, status, _ := CorrectCheck(flip(len(demoRunes) - 1)); fixed != coded || status != "corrected@check1" {
		t.Fatalf("check1 correction: %q, %q", fixed, status)
	}
	if _, status, err := CorrectCheck(string(codedRunes[:2])); err != nil || status != "uncorrectable" {
		t.Fatalf("short input status = %q, %v", status, err)
	}
	if ok, err := VerifyCheck(string(codedRunes[:1])); err != nil || ok {
		t.Fatalf("VerifyCheck on 1-char input = %v, %v", ok, err)
	}
	if _, err := CheckLetters("not-sinhala-abc"); err == nil {
		t.Fatal("expected error for non-Sinhala input")
	}

	// Every single-symbol corruption of the data part must be corrected.
	for i := range []rune(demo) {
		for delta := 1; delta < 64; delta++ {
			corrupted := []rune(demo)
			idx := SymbolIndex(corrupted[i])
			corrupted[i] = Alphabet[(idx+delta)%64]
			text := string(corrupted) + chk
			fixed, status, err := CorrectCheck(text)
			if err != nil {
				t.Fatal(err)
			}
			if fixed != coded || status != "corrected@"+itoa(i) {
				t.Fatalf("corrupt pos %d delta %d: got %q, %q", i, delta, fixed, status)
			}
		}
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
