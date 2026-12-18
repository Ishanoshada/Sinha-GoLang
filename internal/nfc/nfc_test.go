package nfc

import "testing"

func TestNormalizeBasics(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"hello", "hello"},
		// e + combining acute -> precomposed é
		{"e\u0301", "\u00e9"},
		// Sinhala: ka + virama + ra? Use canonical decomposition known to NFC.
		{"\u0D9A\u0DCA\u200D\u0DBB", "\u0D9A\u0DCA\u200D\u0DBB"},
		// Hangul jamo composition: U+1100 U+1161 -> U+AC00
		{"\u1100\u1161", "\uAC00"},
		// Hangul syllable decomposition then recomposition.
		{"\uD55C", "\uD55C"},
		// Compatibility characters must NOT change under NFC.
		{"\u212B", "\u00C5"}, // Angstrom sign has canonical decomposition to Å
		{"\uFB01", "\uFB01"}, // fi ligature is compatibility-only
	}
	for _, c := range cases {
		if got := Normalize(c.in); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIdempotentAndComposition(t *testing.T) {
	samples := []string{
		"e\u0301\u0323",
		"\u1E0B\u0323",
		"\u1100\u1161\u11A8",
		"\uAC00\u11A8",
		"\u0D9A\u0DCA\u200D\u0DBB",
		"a\u0301b\u0327c",
	}
	for _, s := range samples {
		n := Normalize(s)
		if Normalize(n) != n {
			t.Errorf("not idempotent for %q -> %q", s, n)
		}
	}
	if got := Normalize("\u1E0B\u0323"); got != "\u1E0D\u0307" {
		t.Errorf("Normalize(decomposed dot-below) = %q, want %q", got, "\u1E0D\u0307")
	}
}
