package sinha

import (
	"strings"
	"testing"
)

func TestFacadeVersionAndPrimitives(t *testing.T) {
	if Version != "1.2.0" {
		t.Fatalf("Version = %q", Version)
	}
	if Rounds != 12 || Rate != 16 || TagLen != 16 || HashLetters != 43 {
		t.Fatal("unexpected constants")
	}
	key, err := GenerateKey(11)
	if err != nil {
		t.Fatal(err)
	}
	plain := "hello \u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca"
	ct, err := Encrypt(plain, Config{Key: &key, Group: 8})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptString(ct, Config{Key: &key})
	if err != nil {
		t.Fatal(err)
	}
	if got != plain {
		t.Fatalf("roundtrip = %q", got)
	}
	h1, err := Hash(plain, 43, 8, true)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := NewSinhaHash(plain, DOMHash, true)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := stream.Letters(43, 8)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("stream hash %q != %q", h2, h1)
	}
	roll, err := NewSinhaRoll("demo", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roll.Hash("abc"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CorrectCheck(mustWithCheck(t, "\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86")); err != nil {
		t.Fatal(err)
	}
	if _, err := DeriveKey([]byte("pw"), []byte("salt"), 8, 1); err != nil {
		t.Fatal(err)
	}
}

func mustWithCheck(t *testing.T, s string) string {
	t.Helper()
	out, err := WithCheck(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFacadeRSAAndJWT(t *testing.T) {
	pub, priv, err := GenerateKeypair(1024, true)
	if err != nil {
		t.Fatal(err)
	}
	pubText, err := ExportPublic(pub, 8)
	if err != nil {
		t.Fatal(err)
	}
	privText, err := ExportPrivate(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportPublic(pubText); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportPrivate(privText, nil); err != nil {
		t.Fatal(err)
	}
	ct, err := EncryptPK("secret", pub)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := DecryptPKString(ct, priv); err != nil || pt != "secret" {
		t.Fatalf("DecryptPKString = %q, %v", pt, err)
	}
	sig, err := Sign("msg", priv)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify("msg", sig, pub) {
		t.Fatal("facade RSA verify failed")
	}

	key, err := JWTGenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyText, err := key.ToSinhaKey(11)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JWTFromSinhaKeyText(keyText, nil); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"sign", "encrypt", "nested"} {
		tok, err := JWTEncode(JWTObjectOf("sub", "u1"), key, EncodeOptions{Mode: mode, Encoding: "b64"})
		if err != nil {
			t.Fatal(err)
		}
		claims, err := JWTDecode(tok, key)
		if err != nil {
			t.Fatal(err)
		}
		if sub, _ := claims.GetString("sub"); sub != "u1" {
			t.Fatalf("mode %s sub = %q", mode, sub)
		}
	}
}

func TestFacadeJWTIssuer(t *testing.T) {
	key, err := JWTGenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerName := "facade"
	audience := "tests"
	issuer, err := JWTNewSinhaJWT(key, &JWTOptions{Issuer: &issuerName, Audience: &audience})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := issuer.IssuePair("user-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pair.Access, ".") || pair.Family == "" {
		t.Fatalf("unexpected pair: %+v", pair)
	}
	if _, err := issuer.Verify(pair.Access); err != nil {
		t.Fatal(err)
	}
}
