package rsa

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

func flipText(text string, index int) string {
	runes := []rune(text)
	replacement := encoding.Alphabet[0]
	if runes[index] == encoding.Alphabet[0] {
		replacement = encoding.Alphabet[1]
	}
	runes[index] = replacement
	return string(runes)
}

func strPtr(s string) *string { return &s }

func TestKeyClassesAndPolicy(t *testing.T) {
	pub, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Bits() != 1024 || pub.Size != 128 {
		t.Fatalf("pub bits=%d size=%d", pub.Bits(), pub.Size)
	}
	if !strings.Contains(pub.String(), "1024 bits") {
		t.Fatalf("pub String = %q", pub.String())
	}
	if !strings.Contains(prv.String(), "secret hidden") || strings.Contains(prv.String(), prv.D.String()) {
		t.Fatalf("prv String leaks or misses marker: %q", prv.String())
	}
	if prv.Public.N.Cmp(pub.N) != 0 {
		t.Fatal("private/public modulus mismatch")
	}
	raw, err := prv.Raw(new(big.Int).Exp(big.NewInt(42), big.NewInt(int64(pub.E)), pub.N))
	if err != nil {
		t.Fatal(err)
	}
	if raw.Int64() != 42 {
		t.Fatalf("raw decrypt = %s", raw)
	}

	if _, _, err := GenerateKeypair(1024, false); err == nil {
		t.Fatal("1024-bit default should be rejected")
	}
	if _, _, err := GenerateKeypair(512, true); err == nil {
		t.Fatal("512-bit should be rejected")
	}
	if _, _, err := GenerateKeypair(1025, true); err == nil {
		t.Fatal("non-multiple-of-16 should be rejected")
	}
	if _, _, err := GenerateKeypair(2050, false); err == nil {
		t.Fatal("2050-bit should be rejected")
	}
}

func TestRoundTripSizesAndTypes(t *testing.T) {
	pub, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	msgs := []any{
		"", "a", "\u0D86\u0DBA\u0DD4\u0DB6\u0DDD\u0DC0\u0DB1\u0DCA \U0001F510",
		strings.Repeat("x", 500), bytes.Repeat([]byte{0x00, 0x01, 0xFF}, 100),
	}
	for _, msg := range msgs {
		c, err := EncryptPK(msg, pub)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecryptPK(c, prv)
		if err != nil {
			t.Fatal(err)
		}
		var want []byte
		switch m := msg.(type) {
		case string:
			want = []byte(m)
		case []byte:
			want = m
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("round-trip mismatch for %T len=%d", msg, len(want))
		}
	}
	a, _ := EncryptPK("same", pub)
	b, _ := EncryptPK("same", pub)
	if a == b {
		t.Fatal("encryption must be probabilistic")
	}
}

func TestWrongKeyAndTamperRejected(t *testing.T) {
	pub, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	_, prv2, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := EncryptPK("secret", pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPK(c, prv2); err == nil {
		t.Fatal("wrong key should fail")
	}
	flat := strings.ReplaceAll(c, " ", "")
	runes := []rune(flat)
	for _, i := range []int{0, 10, len(runes) / 2, len(runes) - 1} {
		if _, err := DecryptPK(flipText(flat, i), prv); err == nil {
			t.Fatalf("flip at %d accepted", i)
		}
	}
	if _, err := DecryptPK("abc", prv); err == nil {
		t.Fatal("short garbage accepted")
	}
	// Remove 4 letters (3 bytes).
	runes = []rune(flat)
	if _, err := DecryptPK(string(runes[:len(runes)-4]), prv); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
}

func TestSignVerify(t *testing.T) {
	pub, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign("pay 100", prv)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify("pay 100", sig, pub) {
		t.Fatal("valid signature rejected")
	}
	if Verify("pay 900", sig, pub) {
		t.Fatal("tampered message accepted")
	}
	if Verify("pay 100", sig, NewPublicKeyDefault(pub2.N)) {
		t.Fatal("wrong key accepted")
	}
	flat := strings.ReplaceAll(sig, " ", "")
	if Verify("pay 100", flipText(flat, 5), pub) {
		t.Fatal("flipped signature accepted")
	}
	runes := []rune(flat)
	if Verify("pay 100", string(runes[:len(runes)-4]), pub) {
		t.Fatal("truncated signature accepted")
	}
	if Verify("pay 100", "not letters", pub) {
		t.Fatal("invalid letters accepted")
	}
	sig2, err := Sign("m", prv)
	if err != nil {
		t.Fatal(err)
	}
	sig3, _ := Sign("m", prv)
	if sig2 == sig3 {
		t.Fatal("signatures must be randomized")
	}
	payload := []byte{0x00, 0x01}
	payload = append(payload, []byte("contract-v1")...)
	sigB, err := Sign(payload, prv)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(payload, sigB, pub) {
		t.Fatal("bytes signature rejected")
	}
	other := append([]byte(nil), payload...)
	other[len(other)-1] = '2'
	if Verify(other, sigB, pub) {
		t.Fatal("modified bytes accepted")
	}
}

func TestKeyTextSealingAndFingerprint(t *testing.T) {
	pub, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	pubTxt, err := ExportPublic(pub, 8)
	if err != nil {
		t.Fatal(err)
	}
	pubImp, err := ImportPublic(pubTxt)
	if err != nil {
		t.Fatal(err)
	}
	prvTxt, err := ExportPrivate(prv, nil, ExportPrivateConfig{Group: 8})
	if err != nil {
		t.Fatal(err)
	}
	prvImp, err := ImportPrivate(prvTxt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pubImp.N.Cmp(pub.N) != 0 || prvImp.D.Cmp(prv.D) != 0 {
		t.Fatal("export/import mismatch")
	}
	fp1, err := KeyFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	fp2, _ := KeyFingerprint(pubImp)
	fp3, _ := KeyFingerprint(pub2)
	if fp1 != fp2 || fp1 == fp3 {
		t.Fatalf("fingerprints: %q %q %q", fp1, fp2, fp3)
	}

	flat := strings.ReplaceAll(pubTxt, " ", "")
	if _, err := ImportPublic(flipText(flat, 7)); err == nil {
		t.Fatal("corrupted public key accepted")
	}
	if _, err := ImportPrivate(pubTxt, nil); err == nil {
		t.Fatal("public key imported as private")
	}
	if _, err := ExportPrivate(prv, strPtr("pw"), ExportPrivateConfig{KDF: "invalid"}); err == nil {
		t.Fatal("invalid export KDF accepted")
	}
	if _, err := ImportPrivate(prvTxt, nil, ImportPrivateConfig{KDF: "invalid"}); err == nil {
		t.Fatal("invalid import KDF accepted")
	}
}

func TestSinhaKDFSealedPrivateKey(t *testing.T) {
	_, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := kdf.GeneratePassphrase(128, 3)
	if err != nil {
		t.Fatal(err)
	}
	fastExport := ExportPrivateConfig{
		Group: 8, KDF: "sinha", Logn: 8, Passes: 1,
		UnsafeLowCost: true,
	}
	sealed, err := ExportPrivate(prv, &pw, fastExport)
	if err != nil {
		t.Fatal(err)
	}
	fastImport := ImportPrivateConfig{KDF: "sinha", Logn: 8, Passes: 1, UnsafeLowCost: true}
	got, err := ImportPrivate(sealed, &pw, fastImport)
	if err != nil {
		t.Fatal(err)
	}
	if got.D.Cmp(prv.D) != 0 {
		t.Fatal("unsealed private key mismatch")
	}
	// Default auto KDF on sinha-sealed text must fail.
	if _, err := ImportPrivate(sealed, &pw, ImportPrivateConfig{Logn: 8, Passes: 1, UnsafeLowCost: true}); err == nil {
		t.Fatal("sinha-sealed key imported with auto KDF")
	}
	wrong := "wrong " + pw
	if _, err := ImportPrivate(sealed, &wrong, fastImport); err == nil {
		t.Fatal("wrong password accepted")
	}
	prvTxt, err := ExportPrivate(prv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportPrivate(prvTxt, &pw, fastImport); err == nil {
		t.Fatal("unprotected key imported with password")
	}
}

func TestScryptSealedPrivateKey(t *testing.T) {
	_, prv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := kdf.GeneratePassphrase(128, 3)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ExportPrivateConfig{
		Group: 8, KDF: "auto", ScryptLogn: 15, Logn: kdf.MinLogn, Passes: 1,
	}
	sealed, err := ExportPrivate(prv, &pw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ImportPrivate(sealed, &pw)
	if err != nil {
		t.Fatal(err)
	}
	if got.D.Cmp(prv.D) != 0 {
		t.Fatal("unsealed scrypt private key mismatch")
	}
	wrong := "wrong " + pw
	if _, err := ImportPrivate(sealed, &wrong); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := ImportPrivate(sealed, nil); err == nil {
		t.Fatal("missing password accepted")
	}
	// Weak password rejected by scrypt seal.
	weak := "password123"
	_, err = ExportPrivate(prv, &weak, ExportPrivateConfig{Group: 8, KDF: "auto", ScryptLogn: 15})
	var weakErr *kdf.WeakPasswordError
	if !errors.As(err, &weakErr) {
		t.Fatalf("expected WeakPasswordError, got %v", err)
	}
	flat := strings.ReplaceAll(sealed, " ", "")
	runes := []rune(flat)
	for _, i := range []int{4, 8, 30, len(runes) / 2, len(runes) - 1} {
		if _, err := ImportPrivate(flipText(flat, i), &pw); err == nil {
			t.Fatalf("flip at %d accepted", i)
		}
	}
	raw, err := encoding.FromLetters(flat)
	if err != nil {
		t.Fatal(err)
	}
	blob := append([]byte(nil), raw...)
	blob[4] = 40
	text, err := encoding.ToLetters(blob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportPrivate(text, &pw); err == nil {
		t.Fatal("tampered scrypt header accepted")
	}
}
