package kdf

import (
	"encoding/hex"
	"math"
	"testing"
)

func TestDeriveKeyVectors(t *testing.T) {
	if MinLogn != 20 || MaxLogn != 22 || MaxPasses != 8 {
		t.Fatalf("cost constants")
	}
	salt := []byte("salt123456789012")
	k1, err := DeriveKey([]byte("pw"), salt, 10, 1)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k1) != "f7fcf127626f74247e0bce1322a7741d5f3e7473bce84b123968e90b80b7f602" {
		t.Fatalf("derive vector 1 = %s", hex.EncodeToString(k1))
	}
	k1b, _ := DeriveKey([]byte("pw"), salt, 10, 1)
	if hex.EncodeToString(k1b) != hex.EncodeToString(k1) {
		t.Fatalf("not deterministic")
	}
	k2, _ := DeriveKey([]byte("pw"), salt, 10, 2)
	if hex.EncodeToString(k2) != "4f80800cd6dc0e4109d271df63e22abcb8aae54e814df179d50c9bb513c386a7" {
		t.Fatalf("derive vector 2 = %s", hex.EncodeToString(k2))
	}
	other, _ := DeriveKey([]byte("pw"), []byte("salt123456789013"), 10, 1)
	if hex.EncodeToString(other) == hex.EncodeToString(k1) {
		t.Fatalf("salt not binding")
	}
	if _, err := DeriveKey([]byte("pw"), salt, -1, 1); err == nil {
		t.Fatalf("negative logn accepted")
	}
}

func TestCalibrateBounds(t *testing.T) {
	logn, passes := Calibrate(0.05)
	if logn < MinLogn || logn > MaxLogn || passes < 1 || passes > MaxPasses {
		t.Fatalf("calibrate out of range: logn=%d passes=%d", logn, passes)
	}
}

func TestEstimateEntropyVectors(t *testing.T) {
	cases := []struct {
		pw   string
		want float64
	}{
		{"", 0.0},
		{"a", 4.700439718141092},
		{"password", 7.0},
		{"password123", 15.169925001442312},
		{"MySecret123!", 36.27942243332379},
		{"correct horse battery staple", 39.765286098723685},
		{"qwerty", 7.0},
		{"111111", 4.821928094887362},
		{"abc", 7.0},
		{"\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86", 19.5},
		{"\u0d86\u0dba\u0dd4\u0db6\u0ddd\u0dc0\u0db1\u0dca", 48.0},
	}
	for _, tc := range cases {
		got := EstimateEntropy(tc.pw)
		if math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("est(%q) = %.15g want %.15g", tc.pw, got, tc.want)
		}
	}
	// Sanity bounds from Python suite.
	phrase, err := GeneratePassphrase(128, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range splitSpaces(phrase) {
		if len([]rune(word)) > 6 {
			t.Fatalf("word too long: %q", word)
		}
	}
	b := EstimateEntropy(phrase)
	if b < 100 || b > 200 {
		t.Fatalf("phrase entropy %.1f outside 100..200", b)
	}
}

func splitSpaces(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func TestCrackTimeStrings(t *testing.T) {
	cases := []struct {
		bits    float64
		guesses float64
		want    string
	}{
		{10, 1e6, "0.000512 seconds"},
		{28, 1e6, "2.24 minutes"},
		{34, 1e6, "2.39 hours"},
		{39, 1e6, "3.18 days"},
		{128, 1e6, "5.4e+24 years"},
		{0, 1e6, "1e-06 seconds"},
		{256, 1e6, "1.8e+63 years"},
		{1000, 1e6, "1.7e+287 years"},
	}
	for _, tc := range cases {
		if got := CrackTime(tc.bits, tc.guesses); got != tc.want {
			t.Errorf("crack(%v,%v) = %q want %q", tc.bits, tc.guesses, got, tc.want)
		}
	}
}

func TestFormatG3(t *testing.T) {
	cases := map[float64]string{
		0.000123: "0.000123", 0.000512: "0.000512", 0.1: "0.1", 0.5: "0.5",
		1.0: "1", 2.24: "2.24", 12.3: "12.3", 123.4: "123",
		999.4: "999", 999.5: "1e+03", 999.9: "1e+03", 1000.0: "1e+03",
		1234.0: "1.23e+03", 0.0: "0", 1e-5: "1e-05", 0.0001: "0.0001",
		99.95: "100", 9.995: "9.99", 1.005: "1", 2.39: "2.39", 3.18: "3.18",
		5.4e24: "5.4e+24", 1.8e63: "1.8e+63", 1.7e287: "1.7e+287",
	}
	for x, want := range cases {
		if got := formatG3(x); got != want {
			t.Errorf("formatG3(%v) = %q want %q", x, got, want)
		}
	}
}
