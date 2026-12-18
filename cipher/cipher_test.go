package cipher

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

type kat struct {
	Wrap0   [2]string `json:"wrap0"`
	Wrap1   [2]string `json:"wrap1"`
	Wrap15  [2]string `json:"wrap15"`
	Wrap16  [2]string `json:"wrap16"`
	Wrap17  [2]string `json:"wrap17"`
	Wrap64  [2]string `json:"wrap64"`
	Wrap100 [2]string `json:"wrap100"`
}

func TestWrapKAT(t *testing.T) {
	raw, err := os.ReadFile("../testdata/core_kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var k kat
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(100 + i)
	}
	cases := []struct {
		n    int
		want [2]string
	}{
		{0, k.Wrap0}, {1, k.Wrap1}, {15, k.Wrap15}, {16, k.Wrap16},
		{17, k.Wrap17}, {64, k.Wrap64}, {100, k.Wrap100},
	}
	for _, tc := range cases {
		data := make([]byte, tc.n)
		for i := range data {
			data[i] = byte((i * 7) % 256)
		}
		ad := bytes.Repeat([]byte("ad"), tc.n)
		ct, tag := Wrap(key, nonce, ad, data, false)
		if hex.EncodeToString(ct) != tc.want[0] || hex.EncodeToString(tag) != tc.want[1] {
			t.Fatalf("n=%d got (%s,%s) want %v", tc.n, hex.EncodeToString(ct), hex.EncodeToString(tag), tc.want)
		}
		plain, tag2 := Wrap(key, nonce, ad, ct, true)
		if !bytes.Equal(plain, data) || hex.EncodeToString(tag2) != tc.want[1] {
			t.Fatalf("n=%d decrypt mismatch", tc.n)
		}
	}
}

func TestWrapTamper(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	nonce := make([]byte, 16)
	ad := []byte("header")
	_, tag := Wrap(key, nonce, ad, []byte("secret"), false)
	if len(tag) != 16 {
		t.Fatalf("tag length")
	}
	_, tag2 := Wrap(key, nonce, ad, []byte("secreu"), false)
	if bytes.Equal(tag, tag2) {
		t.Fatalf("changed plaintext same tag")
	}
	n2 := append([]byte(nil), nonce...)
	n2[15] = 1
	if _, t2 := Wrap(key, n2, ad, []byte("secret"), false); bytes.Equal(tag, t2) {
		t.Fatalf("changed nonce same tag")
	}
	if _, t2 := Wrap(key, nonce, []byte("HEADER"), []byte("secret"), false); bytes.Equal(tag, t2) {
		t.Fatalf("changed ad same tag")
	}
	if _, t2 := Wrap(bytes.Repeat([]byte{0x43}, 32), nonce, ad, []byte("secret"), false); bytes.Equal(tag, t2) {
		t.Fatalf("changed key same tag")
	}
}

func TestPayloadLen(t *testing.T) {
	for _, n := range []int{0, 1, 10, 50, 59, 60, 61, 100, 500} {
		p := PayloadLen(n)
		if p < 64 || p%3 != 0 || p < 4+n {
			t.Fatalf("PayloadLen(%d)=%d invalid", n, p)
		}
	}
	if PayloadLen(0) != PayloadLen(10) || PayloadLen(0) != PayloadLen(50) {
		t.Fatalf("bucket mismatch")
	}
	if PayloadLen(100) <= PayloadLen(50) || PayloadLen(500) <= PayloadLen(100) {
		t.Fatalf("buckets not monotonic")
	}
}

func TestCheckCostAndSecret(t *testing.T) {
	pw := "pw"
	if err := CheckCost(&pw, kdf.MinLogn, 1, false); err != nil {
		t.Fatal(err)
	}
	if err := CheckCost(&pw, 14, 1, false); err == nil {
		t.Fatalf("weak cost accepted")
	}
	if err := CheckCost(nil, 0, 0, false); err != nil {
		t.Fatalf("key mode should ignore cost: %v", err)
	}
	if _, err := Secret(nil, nil, make([]byte, 16), 20, 1, true, false); err == nil {
		t.Fatalf("missing credentials accepted")
	}
}

func TestEncryptDecryptModes(t *testing.T) {
	key, err := encoding.GenerateKey(8)
	if err != nil {
		t.Fatal(err)
	}
	fast := DefaultConfig()
	fast.Logn = 8
	fast.UnsafeLowCost = true

	cfg := fast
	cfg.Key = &key
	ct, err := Encrypt("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptString(ct, cfg)
	if err != nil || pt != "" {
		t.Fatalf("empty roundtrip = %q, %v", pt, err)
	}
	ct, err = Encrypt("ආයුබෝවන්", cfg)
	if err != nil {
		t.Fatal(err)
	}
	pt, err = DecryptString(ct, cfg)
	if err != nil || pt != "ආයුබෝවන්" {
		t.Fatalf("unicode roundtrip = %q, %v", pt, err)
	}
	rawInput := []byte{0, 1, 2, 'h', 'e', 'l', 'l', 'o'}
	ctBytesInput, err := Encrypt(rawInput, cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Decrypt(ctBytesInput, cfg)
	if err != nil || !bytes.Equal(out, rawInput) {
		t.Fatalf("bytes roundtrip = %v, %v", out, err)
	}

	// Group size is honoured.
	cfgGroup4 := cfg
	cfgGroup4.Group = 4
	ct4, err := Encrypt("hi", cfgGroup4)
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(strings.Fields(ct4)[0])) != 4 {
		t.Fatalf("grouping not 4")
	}
	cfgGroup0 := cfg
	cfgGroup0.Group = 0
	ct0, _ := Encrypt("hi", cfgGroup0)
	if strings.Contains(ct0, " ") {
		t.Fatalf("group=0 should not group")
	}

	// Tampered ciphertext fails.
	runes := []rune(ct)
	orig := encoding.Alphabet[0]
	if runes[len(runes)-1] == orig {
		runes[len(runes)-1] = encoding.Alphabet[1]
	} else {
		runes[len(runes)-1] = orig
	}
	if _, err := Decrypt(string(runes), cfg); err == nil {
		t.Fatalf("tampered ciphertext decrypted")
	}

	// Password modes.
	cfgPw := fast
	weak := "1234"
	cfgPw.Password = &weak
	if _, err := Encrypt("x", cfgPw); err == nil {
		t.Fatalf("weak password accepted without allow_weak")
	}
	cfgPw.AllowWeak = true
	ctPw, err := Encrypt("x", cfgPw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptString(ctPw, cfgPw); err != nil || got != "x" {
		t.Fatalf("weak password roundtrip = %q, %v", got, err)
	}
	// Decrypt should not enforce password strength.
	cfgDec := fast
	cfgDec.Password = &weak
	if got, err := DecryptString(ctPw, cfgDec); err != nil || got != "x" {
		t.Fatalf("password decrypt = %q, %v", got, err)
	}

	// Strong passphrase via generated phrase.
	phrase, err := kdf.GeneratePassphrase(128, 3)
	if err != nil {
		t.Fatal(err)
	}
	cfgPhrase := fast
	cfgPhrase.Password = &phrase
	ctPhrase, err := Encrypt("hello", cfgPhrase)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptString(ctPhrase, cfgPhrase); err != nil || got != "hello" {
		t.Fatalf("phrase roundtrip = %q, %v", got, err)
	}
	other, _ := kdf.GeneratePassphrase(128, 3)
	cfgOther := fast
	cfgOther.Password = &other
	if _, err := Decrypt(ctPhrase, cfgOther); err == nil {
		t.Fatalf("wrong password decrypted")
	}

	// Dual mode and SinhaCipher facade.
	c := NewSinhaCipher(&phrase, &Config{Key: &key, Logn: 8, Passes: 1, UnsafeLowCost: true})
	ctDual, err := c.Encrypt("dual-msg", 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ctDual, " ") {
		t.Fatalf("group 0 should not group")
	}
	if got, err := c.DecryptString(ctDual); err != nil || got != "dual-msg" {
		t.Fatalf("dual decrypt string = %q, %v", got, err)
	}
	if got, err := c.Decrypt(ctDual); err != nil || string(got) != "dual-msg" {
		t.Fatalf("dual decrypt bytes = %q, %v", got, err)
	}
	ctDef, err := c.EncryptDefault("default-group")
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(strings.Fields(ctDef)[0])) != 8 {
		t.Fatalf("EncryptDefault grouping not 8")
	}
	// No credentials.
	if _, err := Encrypt("x", Config{}); err == nil {
		t.Fatalf("encrypt without credentials succeeded")
	}
	// Low cost rejected when not unsafe.
	cfgBad := fast
	cfgBad.Password = &phrase
	cfgBad.UnsafeLowCost = false
	if _, err := Encrypt("x", cfgBad); err == nil {
		t.Fatalf("low cost accepted")
	}
	// Ciphertext length too short for valid ciphertext.
	if _, err := Decrypt("අ", cfg); err == nil {
		t.Fatalf("short ciphertext accepted")
	}
}
