package jwt

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

const testNow = 1_800_000_000.0

func fptr(v float64) *float64 { return &v }
func iptr(v int) *int         { return &v }

func sptr(s string) *string { return &s }
func bptr(b bool) *bool     { return &b }

func fromBytes(t *testing.T, raw []byte, kid *string) *SinhaKey {
	t.Helper()
	k, err := FromBytes(raw, kid)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seqBytes(start, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(start + i)
	}
	return out
}

var (
	testKey  *SinhaKey
	testKey2 *SinhaKey
)

func init() {
	var err error
	testKey, err = FromBytes(seqBytes(0, 32), nil)
	if err != nil {
		panic(err)
	}
	testKey2, err = FromBytes(seqBytes(1, 32), nil)
	if err != nil {
		panic(err)
	}
}

func assertIs[T error](t *testing.T, err error) {
	t.Helper()
	var target T
	if !errors.As(err, &target) {
		t.Fatalf("expected %T, got %T (%v)", target, err, err)
	}
}

func assertJWTErr(t *testing.T, err error) {
	t.Helper()
	var target *JWTError
	if !errors.As(err, &target) {
		t.Fatalf("expected JWTError, got %T (%v)", err, err)
	}
}

func decodeAt(token string, key any, now float64, o DecodeOptions) (*Object, error) {
	if o.Now == nil {
		o.Now = fptr(now)
	}
	return Decode(token, key, o)
}

func mutateAt(token string, idx int, enc string) string {
	alphabet := []rune("\u0D85\u0D86\u0D87\u0D88\u0D89")
	if enc != "sinhala" {
		alphabet = []rune("ABCabc012-_")
	}
	runes := []rune(token)
	repl := alphabet[0]
	for _, c := range alphabet {
		if c != runes[idx] {
			repl = c
			break
		}
	}
	runes[idx] = repl
	return string(runes)
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------

func TestCodecRoundtripAllLengths(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	encs := []string{"sinhala", "b64"}
	for _, enc := range encs {
		for n := 0; n < 40; n++ {
			data := make([]byte, n)
			rng.Read(data)
			seg, err := SegEncode(data, enc, false)
			if err != nil {
				t.Fatal(err)
			}
			got, err := SegDecode(seg, enc, false)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("roundtrip failed enc=%s n=%d", enc, n)
			}
		}
	}
}

func TestCodecExactRequiresMultipleOfThree(t *testing.T) {
	seg, err := SegEncode([]byte("abc"), "sinhala", true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := SegDecode(seg, "sinhala", true)
	if err != nil || string(got) != "abc" {
		t.Fatalf("exact roundtrip: %q, %v", got, err)
	}
	if _, err := SegEncode([]byte("ab"), "sinhala", true); err == nil {
		t.Fatal("expected error for exact length not multiple of 3")
	}
}

func TestCodecStrictRejections(t *testing.T) {
	for _, bad := range []string{"ABC", "A", "ab cd", "ab=="} {
		_, err := SegDecode(bad, "b64", false)
		assertIs[*DecodeError](t, err)
	}
	_, err := SegDecode("\u0D85\u0D86\u0D87", "sinhala", false)
	assertIs[*DecodeError](t, err)
	_, err = SegDecode("hello world", "sinhala", false)
	assertIs[*DecodeError](t, err)
}

func TestCodecB64NonCanonicalTrailingBits(t *testing.T) {
	_, err := SegDecode("QR", "b64", false)
	assertIs[*DecodeError](t, err)
}

// ---------------------------------------------------------------------------
// Sign / Encrypt / Nested
// ---------------------------------------------------------------------------

func TestSignRoundtripBothEncodings(t *testing.T) {
	for _, enc := range []string{"sinhala", "b64"} {
		tok, err := Encode(ObjectOf("a", 1, "name", "\u0DC1\u0DCA\u200D\u0DBB\u0DCA\u0DAD\u0DCA \u0DBD\u0D82\u0D9A\u0DCF"),
			testKey, EncodeOptions{Encoding: enc, Now: fptr(testNow)})
		if err != nil {
			t.Fatal(err)
		}
		claims, err := decodeAt(tok, testKey, testNow+5, DecodeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if name, _ := claims.GetString("name"); name != "\u0DC1\u0DCA\u200D\u0DBB\u0DCA\u0DAD\u0DCA \u0DBD\u0D82\u0D9A\u0DCF" {
			t.Fatalf("name = %q", name)
		}
		if v, _ := claims.Get("iat"); v != int64(testNow) {
			t.Fatalf("iat = %v", v)
		}
		if v, _ := claims.Get("exp"); v != int64(testNow+3600) {
			t.Fatalf("exp = %v", v)
		}
	}
}

func TestSignAsciiTokenIsASCII(t *testing.T) {
	tok, err := Encode(map[string]any{"x": 1}, testKey, EncodeOptions{Encoding: "b64"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range tok {
		if r > 127 {
			t.Fatal("token is not ASCII")
		}
	}
}

func TestSignPayloadReadableButUnforgeable(t *testing.T) {
	tok, err := Encode(map[string]any{"role": "user"}, testKey, EncodeOptions{Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	info, err := InspectUnverified(tok)
	if err != nil {
		t.Fatal(err)
	}
	claimsVal, _ := info.Get("claims")
	claims := claimsVal.(*Object)
	if role, _ := claims.GetString("role"); role != "user" {
		t.Fatalf("role = %q", role)
	}
	if v, _ := info.Get("verified"); v != false {
		t.Fatalf("verified = %v", v)
	}
}

func TestSignWrongKey(t *testing.T) {
	tok, _ := Encode(map[string]any{}, testKey, EncodeOptions{Now: fptr(testNow)})
	_, err := decodeAt(tok, testKey2, testNow, DecodeOptions{})
	assertIs[*InvalidSignatureError](t, err)
}

func TestSignEveryPositionTamperDetected(t *testing.T) {
	for _, enc := range []string{"sinhala", "b64"} {
		tok, err := Encode(map[string]any{"r": "u"}, testKey, EncodeOptions{Encoding: enc, Now: fptr(testNow)})
		if err != nil {
			t.Fatal(err)
		}
		runes := []rune(tok)
		for i, ch := range runes {
			if ch == '.' {
				continue
			}
			bad := mutateAt(tok, i, enc)
			_, err := decodeAt(bad, testKey, testNow, DecodeOptions{})
			if err == nil {
				t.Fatalf("%s@%d: mutated token accepted", enc, i)
			}
			assertJWTErr(t, err)
		}
	}
}

func TestSignSegmentSwapAndTruncate(t *testing.T) {
	a, _ := Encode(map[string]any{"u": "a"}, testKey, EncodeOptions{Now: fptr(testNow)})
	b, _ := Encode(map[string]any{"u": "b"}, testKey, EncodeOptions{Now: fptr(testNow)})
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	swapped := pa[0] + "." + pb[1] + "." + pa[2]
	_, err := decodeAt(swapped, testKey, testNow, DecodeOptions{})
	assertIs[*InvalidSignatureError](t, err)

	runes := []rune(a)
	bads := []string{
		string(runes[:len(runes)-4]),
		a + "x",
		strings.Join(pa[:2], "."),
		a + ".extra",
		"", ".", "..",
	}
	for _, bad := range bads {
		_, err := decodeAt(bad, testKey, testNow, DecodeOptions{})
		if err == nil {
			t.Fatalf("bad token accepted: %q", bad)
		}
		assertJWTErr(t, err)
	}
}

func TestSignAlgConfusionAndNone(t *testing.T) {
	tok, _ := Encode(map[string]any{}, testKey, EncodeOptions{Now: fptr(testNow)})
	_, err := decodeAt(tok, testKey, testNow, DecodeOptions{Algorithms: []string{"SMAC240"}})
	assertIs[*UnsupportedAlgorithmError](t, err)

	h, _ := SegEncode([]byte(`{"alg": "none", "typ": "SJWT"}`), "b64", false)
	p, _ := SegEncode([]byte(`{"exp":9999999999}`), "b64", false)
	_, err = decodeAt(h+"."+p+".AAAA", testKey, testNow, DecodeOptions{})
	assertIs[*UnsupportedAlgorithmError](t, err)
}

func TestSignAlg240(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{Alg: "SMAC240", Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := decodeAt(tok, testKey, testNow, DecodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := claims.Get("iat"); v != int64(testNow) {
		t.Fatalf("iat = %v", v)
	}
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{Algorithms: []string{"SMAC144"}})
	assertIs[*UnsupportedAlgorithmError](t, err)
}

func TestSignReservedHeadersBlocked(t *testing.T) {
	_, err := Sign(map[string]any{}, testKey, SignOptions{Headers: map[string]any{"alg": "none"}})
	if err == nil {
		t.Fatal("expected reserved header error")
	}
}

func TestSignCustomHeaderSurvives(t *testing.T) {
	tok, err := Sign(ObjectOf("exp", int64(testNow+9)), testKey, SignOptions{Headers: map[string]any{"ver": 3}})
	if err != nil {
		t.Fatal(err)
	}
	hdr, _, err := VerifySignature(tok, testKey)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := hdr.Get("ver")
	f, isNum := numericValue(v)
	if !ok || !isNum || f != 3 {
		t.Fatalf("ver = %v", v)
	}
}

func TestSignMACAndEncSubkeysDiffer(t *testing.T) {
	macKey := testKey.MacKey()
	encKey := testKey.EncKey()
	if bytes.Equal(macKey, encKey) {
		t.Fatal("mac and enc subkeys equal")
	}
	if bytes.Equal(macKey, seqBytes(0, 32)) || bytes.Equal(encKey, seqBytes(0, 32)) {
		t.Fatal("subkey equals master")
	}
}

func TestEncryptRoundtripAndOpaque(t *testing.T) {
	for _, enc := range []string{"sinhala", "b64"} {
		tok, err := Encode(map[string]any{"secret": "SECRET-VALUE-123"}, testKey,
			EncodeOptions{Mode: "encrypt", Encoding: enc, Now: fptr(testNow)})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(tok, "SECRET-VALUE") {
			t.Fatal("plaintext leaked into token")
		}
		claims, err := decodeAt(tok, testKey, testNow, DecodeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := claims.GetString("secret"); v != "SECRET-VALUE-123" {
			t.Fatalf("secret = %q", v)
		}
		info, err := InspectUnverified(tok)
		if err != nil {
			t.Fatal(err)
		}
		if info.Has("claims") {
			t.Fatal("inspect must not expose claims of encrypted token")
		}
	}
}

func TestEncryptWrongKey(t *testing.T) {
	tok, _ := Encode(map[string]any{}, testKey, EncodeOptions{Mode: "encrypt", Now: fptr(testNow)})
	_, err := decodeAt(tok, testKey2, testNow, DecodeOptions{})
	assertIs[*DecryptionError](t, err)
}

func TestEncryptEveryPositionTamperDetected(t *testing.T) {
	for _, enc := range []string{"sinhala", "b64"} {
		tok, _ := Encode(map[string]any{"k": "v"}, testKey, EncodeOptions{Mode: "encrypt", Encoding: enc, Now: fptr(testNow)})
		runes := []rune(tok)
		for i, ch := range runes {
			if ch == '.' {
				continue
			}
			_, err := decodeAt(mutateAt(tok, i, enc), testKey, testNow, DecodeOptions{})
			if err == nil {
				t.Fatalf("%s@%d: mutated token accepted", enc, i)
			}
			assertJWTErr(t, err)
		}
	}
}

func TestEncryptNonceRandomised(t *testing.T) {
	a, _ := Encode(map[string]any{"k": 1}, testKey, EncodeOptions{Mode: "encrypt", Now: fptr(testNow)})
	b, _ := Encode(map[string]any{"k": 1}, testKey, EncodeOptions{Mode: "encrypt", Now: fptr(testNow)})
	if a == b {
		t.Fatal("encrypted tokens must be randomized")
	}
}

func TestEncryptHeaderBoundAsAD(t *testing.T) {
	tok, _ := Encode(map[string]any{}, testKey, EncodeOptions{Mode: "encrypt", Headers: map[string]any{"x": 1}, Now: fptr(testNow)})
	other, _ := Encode(map[string]any{}, testKey, EncodeOptions{Mode: "encrypt", Headers: map[string]any{"x": 2}, Now: fptr(testNow)})
	idx := strings.IndexByte(tok, '.')
	rest := tok[idx+1:]
	otherIdx := strings.IndexByte(other, '.')
	forged := other[:otherIdx] + "." + rest
	_, err := decodeAt(forged, testKey, testNow, DecodeOptions{})
	assertIs[*DecryptionError](t, err)
}

func TestEncryptRawBytesAndBigPayload(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	blob := make([]byte, 5000)
	rng.Read(blob)
	tok, err := Encrypt(blob, testKey, EncryptOptions{Encoding: "b64"})
	if err != nil {
		t.Fatal(err)
	}
	_, plain, err := Decrypt(tok, testKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, blob) {
		t.Fatal("big payload mismatch")
	}
}

func TestEncryptPadmeHidesExactLength(t *testing.T) {
	lens := map[int]bool{}
	for n := 1; n < 40; n++ {
		tok, err := Encrypt(bytes.Repeat([]byte("x"), n), testKey, EncryptOptions{Encoding: "b64"})
		if err != nil {
			t.Fatal(err)
		}
		lens[len([]rune(tok))] = true
	}
	if len(lens) > 3 {
		t.Fatalf("too many distinct lengths: %d", len(lens))
	}
}

func TestEncryptAcceptModes(t *testing.T) {
	signed, _ := Encode(map[string]any{}, testKey, EncodeOptions{Now: fptr(testNow)})
	_, err := decodeAt(signed, testKey, testNow, DecodeOptions{Accept: []string{"encrypted"}})
	assertIs[*UnsupportedAlgorithmError](t, err)

	encrypted, _ := Encode(map[string]any{}, testKey, EncodeOptions{Mode: "encrypt", Now: fptr(testNow)})
	_, err = decodeAt(encrypted, testKey, testNow, DecodeOptions{Accept: []string{"signed", "nested"}})
	assertIs[*UnsupportedAlgorithmError](t, err)
}

func TestNestedRoundtripSeparateKeys(t *testing.T) {
	tok, err := Encode(map[string]any{"a": 1}, testKey,
		EncodeOptions{Mode: "nested", EncryptionKey: testKey2, Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	tc, err := DecodeComplete(tok, testKey, DecodeOptions{EncryptionKey: testKey2, Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if tc.Kind != "nested" {
		t.Fatalf("kind = %q", tc.Kind)
	}
	if typ, _ := tc.InnerHeader.GetString("typ"); typ != "SJWT" {
		t.Fatalf("inner typ = %q", typ)
	}
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{})
	assertIs[*DecryptionError](t, err)
}

func TestNestedInnerSignedWithOtherKeyRejected(t *testing.T) {
	inner, err := Sign(ObjectOf("exp", int64(testNow+99)), testKey2, SignOptions{Encoding: "b64"})
	if err != nil {
		t.Fatal(err)
	}
	outer, err := Encrypt(inner, testKey, EncryptOptions{cty: "SJWT"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(outer, testKey, testNow, DecodeOptions{})
	assertIs[*InvalidSignatureError](t, err)
}

func TestNestedInnerAsciiKeepsItSmall(t *testing.T) {
	tok, err := Encode(map[string]any{"a": 1}, testKey, EncodeOptions{Mode: "nested", Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if utf8.RuneCountInString(tok) >= 700 {
		t.Fatalf("nested token too large: %d chars", utf8.RuneCountInString(tok))
	}
}

// ---------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------

func TestClaimsExpiryAndLeeway(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{ExpiresIn: 60, Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAt(tok, testKey, testNow+59, DecodeOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow+60, DecodeOptions{})
	assertIs[*ExpiredTokenError](t, err)
	if _, err := decodeAt(tok, testKey, testNow+70, DecodeOptions{Leeway: 15}); err != nil {
		t.Fatal(err)
	}
}

func TestClaimsNbfIatFuture(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{NotBefore: "1m", Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow+10, DecodeOptions{})
	assertIs[*ImmatureTokenError](t, err)
	if _, err := decodeAt(tok, testKey, testNow+61, DecodeOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow-100, DecodeOptions{})
	assertIs[*ImmatureTokenError](t, err)
}

func TestClaimsRequireExpDefault(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{ExpiresIn: NoExpiry, Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{})
	assertIs[*MissingClaimError](t, err)
	claims, err := decodeAt(tok, testKey, testNow, DecodeOptions{RequireExp: bptr(false)})
	if err != nil {
		t.Fatal(err)
	}
	if !claims.Has("iat") {
		t.Fatal("iat missing")
	}
}

func TestClaimsIssuerAudienceSubject(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{
		Issuer: sptr("api"), Audience: []string{"web", "ios"}, Subject: sptr("u1"), Now: fptr(testNow),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAt(tok, testKey, testNow, DecodeOptions{Issuer: "api", Audience: "ios", Subject: sptr("u1")}); err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{Issuer: "other", Audience: "web"})
	assertIs[*InvalidIssuerError](t, err)
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{Issuer: "api", Audience: "android"})
	assertIs[*InvalidAudienceError](t, err)
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{})
	assertIs[*InvalidAudienceError](t, err)
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{Audience: "web", Subject: sptr("u2")})
	assertIs[*InvalidSubjectError](t, err)

	noAud, _ := Encode(map[string]any{}, testKey, EncodeOptions{Now: fptr(testNow)})
	_, err = decodeAt(noAud, testKey, testNow, DecodeOptions{Audience: "web"})
	assertIs[*MissingClaimError](t, err)
}

func TestClaimsMaxAgeAndRequired(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{ExpiresIn: "1d", Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow+120, DecodeOptions{MaxAge: 60})
	assertIs[*ExpiredTokenError](t, err)
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{Required: []string{"role"}})
	assertIs[*MissingClaimError](t, err)
}

func TestClaimsMalformedTypes(t *testing.T) {
	bads := []map[string]any{
		{"exp": "soon"},
		{"exp": true},
		{"nbf": nil},
		{"aud": 5},
		{"iss": 3},
	}
	for _, bad := range bads {
		tok, err := Sign(bad, testKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = decodeAt(tok, testKey, testNow, DecodeOptions{RequireExp: bptr(false), Audience: "x"})
		if err == nil {
			t.Fatalf("bad claims %v accepted", bad)
		}
		assertIs[*InvalidClaimError](t, err)
	}
}

func TestClaimsJSONHardening(t *testing.T) {
	raws := [][]byte{
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"exp":NaN}`),
		[]byte(`[1]`),
		{0xff, 0xfe},
		[]byte(`nope`),
	}
	for _, raw := range raws {
		tok, err := Sign(raw, testKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = decodeAt(tok, testKey, testNow, DecodeOptions{RequireExp: bptr(false)})
		if err == nil {
			t.Fatalf("bad payload %q accepted", raw)
		}
		assertIs[*DecodeError](t, err)
	}
}

func TestClaimsExplicitClaimsWin(t *testing.T) {
	tok, err := Encode(ObjectOf("exp", int64(testNow+5), "iss", "mine"), testKey,
		EncodeOptions{Issuer: sptr("x"), ExpiresIn: 999, Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeAt(tok, testKey, testNow, DecodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expV, _ := c.Get("exp")
	issV, _ := c.Get("iss")
	if expV != int64(testNow+5) || issV != "mine" {
		t.Fatalf("exp=%v iss=%v", expV, issV)
	}
}

func TestDurationParser(t *testing.T) {
	if v, err := ParseDuration("1h30m"); err != nil || v != 5400 {
		t.Fatalf("1h30m = %v, %v", v, err)
	}
	if v, err := ParseDuration("2d"); err != nil || v != 172800 {
		t.Fatalf("2d = %v, %v", v, err)
	}
	if v, err := ParseDuration(90); err != nil || v != 90 {
		t.Fatalf("90 = %v, %v", v, err)
	}
	bads := []any{"", "abc", "-5", "5x", true, math.NaN()}
	for _, bad := range bads {
		if _, err := ParseDuration(bad); err == nil {
			t.Fatalf("bad duration %v accepted", bad)
		}
	}
}

func TestClaimsSizeLimit(t *testing.T) {
	_, err := decodeAt(strings.Repeat("A", 100), testKey, testNow, DecodeOptions{MaxSize: 50})
	assertIs[*DecodeError](t, err)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

func TestKeySinhaKeyTextRoundtrip(t *testing.T) {
	// Generate a standard 44-letter key via the JWT key API.
	text, err := testKey.ToSinhaKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := FromSinhaKeyText(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Equal(testKey) {
		t.Fatal("key text roundtrip mismatch")
	}
	back, err := k.ToSinhaKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := FromSinhaKeyText(back, nil)
	if err != nil || !k2.Equal(k) {
		t.Fatalf("double roundtrip failed: %v", err)
	}
	tok, err := Encode(map[string]any{}, text, EncodeOptions{Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAt(tok, text, testNow, DecodeOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestKeyBadKeys(t *testing.T) {
	bads := []any{"not a key", []byte("short"), 12, nil}
	for _, bad := range bads {
		_, err := Encode(map[string]any{}, bad)
		if err == nil {
			t.Fatalf("bad key %T accepted", bad)
		}
		assertIs[*InvalidKeyError](t, err)
	}
	valid, _ := testKey.ToSinhaKey(0)
	runes := []rune(valid)
	corrupt := string(runes[:len(runes)-2]) + "\u0D9A\u0D9A"
	if _, err := FromSinhaKeyText(corrupt, nil); err == nil {
		t.Fatal("corrupt key text accepted")
	}
}

func TestKeyPasswordKey(t *testing.T) {
	salt := bytes.Repeat([]byte("s"), 16)
	opts := PasswordKeyOptions{Logn: 8, UnsafeLowCost: true}
	k, err := FromPassword("correct horse battery staple", salt, opts)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := FromPassword("correct horse battery staple", salt, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Equal(k2) {
		t.Fatal("password key derivation not deterministic")
	}
}

func TestKeyReprHidesSecret(t *testing.T) {
	repr := testKey.String()
	if strings.Contains(repr, hex.EncodeToString(testKey.Master())) {
		t.Fatal("repr leaks master secret")
	}
	if !strings.Contains(repr, "fingerprint") {
		t.Fatal("repr should include fingerprint")
	}
}

func TestKeyRingRotation(t *testing.T) {
	oldKey, err := GenerateSinhaKey(sptr("2026-01"))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyRing(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	tokOld, err := Encode(map[string]any{}, ring)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := GenerateSinhaKey(sptr("2026-06"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Add(newKey, true); err != nil {
		t.Fatal(err)
	}
	tokNew, err := Encode(map[string]any{}, ring)
	if err != nil {
		t.Fatal(err)
	}
	infoOld, _ := InspectUnverified(tokOld)
	hOld, _ := infoOld.Get("header")
	if kid, _ := hOld.(*Object).GetString("kid"); kid != "2026-01" {
		t.Fatalf("old kid = %q", kid)
	}
	infoNew, _ := InspectUnverified(tokNew)
	hNew, _ := infoNew.Get("header")
	if kid, _ := hNew.(*Object).GetString("kid"); kid != "2026-06" {
		t.Fatalf("new kid = %q", kid)
	}
	if _, err := Decode(tokOld, ring); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(tokNew, ring); err != nil {
		t.Fatal(err)
	}
	if err := ring.Remove("2026-01"); err != nil {
		t.Fatal(err)
	}
	_, err = Decode(tokOld, ring)
	assertIs[*UnknownKeyIdError](t, err)
}

func TestKeyKidCannotRedirectToWrongKey(t *testing.T) {
	a, _ := GenerateSinhaKey(sptr("a"))
	b, _ := GenerateSinhaKey(sptr("b"))
	ring, err := NewKeyRing(a, b)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Encode(map[string]any{}, a)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	forgedH, _ := SegEncode([]byte(`{"alg":"SMAC144","typ":"SJWT","kid":"b"}`), "sinhala", false)
	_, err = Decode(forgedH+"."+parts[1]+"."+parts[2], ring)
	assertJWTErr(t, err)
}

func TestKeyCallableResolver(t *testing.T) {
	tok, err := Encode(map[string]any{}, testKey, EncodeOptions{Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	resolver := SimpleKeyResolver(func(header *Object) any { return testKey })
	claims, err := decodeAt(tok, resolver, testNow, DecodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := claims.Get("iat"); v != int64(testNow) {
		t.Fatalf("iat = %v", v)
	}
}

func TestKeyRingWithoutKidTriesAll(t *testing.T) {
	tok, _ := Encode(map[string]any{}, testKey2, EncodeOptions{Now: fptr(testNow)})
	ring, err := NewKeyRing(testKey, testKey2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAt(tok, ring, testNow, DecodeOptions{}); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------

func TestRevocationRevokeAndExpire(t *testing.T) {
	now := []float64{100}
	rl := NewRevocationList(RevocationOptions{Clock: func() float64 { return now[0] }})
	if err := rl.Revoke("x", fptr(150)); err != nil {
		t.Fatal(err)
	}
	if !rl.IsRevoked("x") {
		t.Fatal("x should be revoked")
	}
	now[0] = 151
	if rl.IsRevoked("x") {
		t.Fatal("x should have expired")
	}
}

func TestRevocationConsumeAtomicUnderThreads(t *testing.T) {
	rl := NewRevocationList()
	var mu sync.Mutex
	wins := 0
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := rl.Consume("one", nil)
			if err == nil && ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("wins = %d, want 1", wins)
	}
}

func TestRevocationDecodeHonours(t *testing.T) {
	rl := NewRevocationList()
	tok, _ := Encode(map[string]any{}, testKey, EncodeOptions{JTI: true, Now: fptr(testNow)})
	claims, err := decodeAt(tok, testKey, testNow, DecodeOptions{Revocations: rl})
	if err != nil {
		t.Fatal(err)
	}
	jti, _ := claims.GetString("jti")
	if err := rl.Revoke(jti, nil); err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{Revocations: rl})
	assertIs[*RevokedTokenError](t, err)
}

// ---------------------------------------------------------------------------
// Issuer
// ---------------------------------------------------------------------------

func newTestIssuer(t *testing.T, clock *[]float64, mutate func(*JWTOptions)) *SinhaJWT {
	t.Helper()
	opts := &JWTOptions{
		Issuer:   sptr("api"),
		Audience: sptr("web"),
		Clock:    func() float64 { return (*clock)[0] },
	}
	if mutate != nil {
		mutate(opts)
	}
	j, err := NewSinhaJWT(testKey, opts)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestIssuerPairAndVerify(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	pair, err := jwt.IssuePair("u1", map[string]any{"role": "admin"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := jwt.Verify(pair.Access, VerifyOptions{TokenUse: sptr("access")})
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := c.GetString("sub")
	role, _ := c.GetString("role")
	fam, _ := c.GetString("fam")
	if sub != "u1" || role != "admin" || fam != pair.Family {
		t.Fatalf("sub=%q role=%q fam=%q", sub, role, fam)
	}
	_, err = jwt.Verify(pair.Refresh, VerifyOptions{TokenUse: sptr("access")})
	assertIs[*InvalidClaimError](t, err)
}

func TestIssuerExpiryViaClock(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	pair, err := jwt.IssuePair("u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	clk[0] += 16 * 60
	_, err = jwt.Verify(pair.Access)
	assertIs[*ExpiredTokenError](t, err)
	if _, err := jwt.Verify(pair.Refresh, VerifyOptions{TokenUse: sptr("refresh")}); err != nil {
		t.Fatal(err)
	}
}

func TestIssuerRefreshRotationAndReuseDetection(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	p1, err := jwt.IssuePair("u1", map[string]any{"role": "admin"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := jwt.Refresh(p1.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	c, err := jwt.Verify(p2.Access)
	if err != nil {
		t.Fatal(err)
	}
	if role, _ := c.GetString("role"); role != "admin" {
		t.Fatalf("role = %q", role)
	}
	if p2.Family != p1.Family {
		t.Fatal("family changed on refresh")
	}
	_, err = jwt.Refresh(p1.Refresh)
	assertIs[*ReplayError](t, err)
	_, err = jwt.Verify(p2.Access)
	assertIs[*RevokedTokenError](t, err)
	_, err = jwt.Refresh(p2.Refresh)
	assertIs[*RevokedTokenError](t, err)
}

func TestIssuerRevokeTokenAndFamily(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	p, err := jwt.IssuePair("u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := jwt.Revoke(p.Access); err != nil {
		t.Fatal(err)
	}
	_, err = jwt.Verify(p.Access)
	assertIs[*RevokedTokenError](t, err)
	if _, err := jwt.Verify(p.Refresh, VerifyOptions{TokenUse: sptr("refresh")}); err != nil {
		t.Fatal(err)
	}
	if err := jwt.Revoke(p.Refresh, RevokeOptions{Family: true}); err != nil {
		t.Fatal(err)
	}
	_, err = jwt.Verify(p.Refresh, VerifyOptions{TokenUse: sptr("refresh")})
	assertIs[*RevokedTokenError](t, err)
}

func TestIssuerOneTimeToken(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	tok, err := jwt.Issue(sptr("u1"), nil, IssueOptions{TTL: "5m"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwt.Verify(tok, VerifyOptions{Once: true}); err != nil {
		t.Fatal(err)
	}
	_, err = jwt.Verify(tok, VerifyOptions{Once: true})
	assertIs[*ReplayError](t, err)
}

func TestIssuerWrongAudienceIssuer(t *testing.T) {
	clk := []float64{testNow}
	other, err := NewSinhaJWT(testKey, &JWTOptions{
		Issuer: sptr("evil"), Audience: sptr("web"),
		Clock: func() float64 { return clk[0] },
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := other.Issue(sptr("u"), nil)
	if err != nil {
		t.Fatal(err)
	}
	jwt := newTestIssuer(t, &clk, nil)
	_, err = jwt.Verify(tok)
	assertIs[*InvalidIssuerError](t, err)
}

func TestIssuerEncryptedAndNestedModes(t *testing.T) {
	clk := []float64{testNow}
	for _, mode := range []string{"encrypt", "nested"} {
		var encKey any
		if mode == "nested" {
			encKey = testKey2
		}
		j, err := NewSinhaJWT(testKey, &JWTOptions{
			Mode: mode, EncryptionKey: encKey, Issuer: sptr("api"),
			Clock: func() float64 { return clk[0] },
		})
		if err != nil {
			t.Fatal(err)
		}
		pair, err := j.IssuePair("u1", map[string]any{"pii": "x"})
		if err != nil {
			t.Fatal(err)
		}
		c, err := j.Verify(pair.Access)
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := c.GetString("pii"); v != "x" {
			t.Fatalf("mode %s pii = %q", mode, v)
		}
		p2, err := j.Refresh(pair.Refresh)
		if err != nil {
			t.Fatal(err)
		}
		if p2.Family != pair.Family {
			t.Fatalf("mode %s family changed", mode)
		}
	}

	signedJWT := newTestIssuer(t, &clk, nil)
	encTok, _ := Encode(map[string]any{}, testKey, EncodeOptions{Mode: "encrypt", Now: fptr(testNow)})
	_, err := signedJWT.Verify(encTok, VerifyOptions{Accept: []string{"signed"}})
	assertIs[*UnsupportedAlgorithmError](t, err)
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

func TestSecurityRefreshCannotBeUsedAsAccess(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	pair, _ := jwt.IssuePair("u1", nil)
	_, err := jwt.Verify(pair.Refresh)
	assertIs[*InvalidClaimError](t, err)
	if _, err := jwt.Verify(pair.Access); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityFamilyRevocationOutlivesReusedToken(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	day := 86400.0
	p1, err := jwt.IssuePair("u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	clk[0] += 6 * day
	p2, err := jwt.Refresh(p1.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	clk[0] += day / 2
	_, err = jwt.Refresh(p1.Refresh)
	assertIs[*ReplayError](t, err)
	clk[0] = testNow + 8*day
	_, err = jwt.Refresh(p2.Refresh)
	assertIs[*RevokedTokenError](t, err)
}

func TestSecurityAbsoluteSessionLifetime(t *testing.T) {
	clk := []float64{testNow}
	jwt := newTestIssuer(t, &clk, nil)
	pair, err := jwt.IssuePair("u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		clk[0] += 5 * 86400
		pair, err = jwt.Refresh(pair.Refresh)
		if err != nil {
			t.Fatalf("refresh %d failed: %v", i, err)
		}
	}
	clk[0] += 6 * 86400
	_, err = jwt.Refresh(pair.Refresh)
	assertIs[*ExpiredTokenError](t, err)
}

func TestSecurityCritHeaderRejected(t *testing.T) {
	tok, err := Sign(ObjectOf("exp", int64(testNow+9)), testKey,
		SignOptions{Headers: map[string]any{"crit": []string{"x"}, "x": 1}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(tok, testKey, testNow, DecodeOptions{})
	assertIs[*UnsupportedAlgorithmError](t, err)
}

func TestSecurityWeakKeysRejected(t *testing.T) {
	bads := [][]byte{
		bytes.Repeat([]byte{0}, 32),
		bytes.Repeat([]byte("A"), 32),
		bytes.Repeat([]byte("ab"), 16),
		bytes.Repeat([]byte("abc"), 12),
	}
	for _, raw := range bads {
		_, err := FromBytes(raw, nil)
		assertIs[*InvalidKeyError](t, err)
	}
}

func TestSecurityPasswordKDFFloor(t *testing.T) {
	_, err := FromPassword("pw", bytes.Repeat([]byte("s"), 16), PasswordKeyOptions{Logn: 8})
	assertIs[*InvalidKeyError](t, err)
	_, err = FromPassword("pw", []byte("short"))
	assertIs[*InvalidKeyError](t, err)
}

func TestSecurityContextDerivedKeysIsolated(t *testing.T) {
	a, err := testKey.Derive("billing", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := testKey.Derive("search", nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Encode(map[string]any{}, a, EncodeOptions{Now: fptr(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAt(tok, a, testNow, DecodeOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, other := range []*SinhaKey{b, testKey} {
		_, err := decodeAt(tok, other, testNow, DecodeOptions{})
		assertIs[*InvalidSignatureError](t, err)
	}
	_, err = testKey.Derive("", nil)
	assertIs[*InvalidKeyError](t, err)
}

func TestSecurityBareStringAcceptAndAlgorithms(t *testing.T) {
	tok, _ := Encode(map[string]any{}, testKey, EncodeOptions{Now: fptr(testNow)})
	if _, err := decodeAt(tok, testKey, testNow, DecodeOptions{Accept: "signed", Algorithms: "SMAC144"}); err != nil {
		t.Fatal(err)
	}
	_, err := decodeAt(tok, testKey, testNow, DecodeOptions{Accept: "encrypted"})
	assertIs[*UnsupportedAlgorithmError](t, err)
}

func TestSecurityUnknownKidIsTokenError(t *testing.T) {
	zzz, _ := GenerateSinhaKey(sptr("zzz"))
	tok, _ := Encode(map[string]any{}, zzz, EncodeOptions{Now: fptr(testNow)})
	a, _ := GenerateSinhaKey(sptr("a"))
	ring, _ := NewKeyRing(a)
	_, err := decodeAt(tok, ring, testNow, DecodeOptions{})
	var target *InvalidTokenError
	if !errors.As(err, &target) {
		t.Fatalf("expected InvalidTokenError, got %T (%v)", err, err)
	}
}

func TestSecurityBearerExtraction(t *testing.T) {
	h := sptr("Bearer abc.def.ghi")
	got, err := ExtractBearer(h)
	if err != nil || got != "abc.def.ghi" {
		t.Fatalf("ExtractBearer = %q, %v", got, err)
	}
	if _, err := ExtractBearer(nil); err == nil {
		t.Fatal("nil accepted")
	}
	for _, bad := range []string{"", "Bearer", "Bearer a b", "Basic abc", "Bearer  x", "bearer"} {
		_, err := ExtractBearer(sptr(bad))
		assertIs[*DecodeError](t, err)
	}
}

func TestSecurityUnserialisableClaims(t *testing.T) {
	_, err := Encode(map[string]any{"x": math.NaN()}, testKey)
	assertJWTErr(t, err)
	_, err = Encode(map[string]any{"x": struct{}{}}, testKey)
	assertJWTErr(t, err)
}

func TestSecurityEmptyPayloadRejected(t *testing.T) {
	if _, err := Sign([]byte{}, testKey); err == nil {
		t.Fatal("empty payload accepted")
	}
}

func TestSecurityDecryptNeverReturnsUnauthenticatedData(t *testing.T) {
	tok, err := Encrypt([]byte("top secret payload"), testKey, EncryptOptions{Encoding: "b64"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	zeroTag, _ := SegEncode(make([]byte, 16), "b64", false)
	forged := strings.Join([]string{parts[0], parts[1], parts[2], zeroTag}, ".")
	_, _, err = Decrypt(forged, testKey)
	assertIs[*DecryptionError](t, err)
}

// ---------------------------------------------------------------------------
// Recode
// ---------------------------------------------------------------------------

func TestRecodePreservesValidityAllModes(t *testing.T) {
	for _, mode := range []string{"sign", "encrypt", "nested"} {
		for _, pair := range [][2]string{{"sinhala", "b64"}, {"b64", "sinhala"}} {
			src, dst := pair[0], pair[1]
			tok, err := Encode(ObjectOf("name", "\u0DC1\u0DCA\u200D\u0DBB\u0DCA\u0DAD\u0DCA \u0DBD\u0D82\u0D9A\u0DCF", "n", 1),
				testKey, EncodeOptions{Mode: mode, Encoding: src, Now: fptr(testNow)})
			if err != nil {
				t.Fatal(err)
			}
			other, err := Recode(tok, dst)
			if err != nil {
				t.Fatal(err)
			}
			if other == tok {
				t.Fatal("recode did not change token")
			}
			claims, err := decodeAt(other, testKey, testNow, DecodeOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if name, _ := claims.GetString("name"); name != "\u0DC1\u0DCA\u200D\u0DBB\u0DCA\u0DAD\u0DCA \u0DBD\u0D82\u0D9A\u0DCF" {
				t.Fatalf("name = %q", name)
			}
			back, err := Recode(other, src)
			if err != nil {
				t.Fatal(err)
			}
			if back != tok {
				t.Fatal("recode roundtrip not exact")
			}
		}
	}
	base, err := Encode(map[string]any{}, testKey)
	if err != nil {
		t.Fatal(err)
	}
	ascii, err := Recode(base, "b64")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range ascii {
		if r > 127 {
			t.Fatal("recoded token not ASCII")
		}
	}
}

func TestRecodeDoesNotLaunderForgeries(t *testing.T) {
	tok, _ := Encode(map[string]any{"r": "user"}, testKey, EncodeOptions{Encoding: "b64", Now: fptr(testNow)})
	parts := strings.Split(tok, ".")
	forgedPayload, _ := SegEncode([]byte(`{"r":"root"}`), "b64", false)
	forged, err := Recode(parts[0]+"."+forgedPayload+"."+parts[2], "sinhala")
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeAt(forged, testKey, testNow, DecodeOptions{RequireExp: bptr(false)})
	assertIs[*InvalidSignatureError](t, err)

	_, err = Recode("not.a.token!", "sinhala")
	assertIs[*DecodeError](t, err)
	if _, err := Recode(tok, "latin1"); err == nil {
		t.Fatal("unknown encoding accepted")
	}
}

func TestRecodeMACOverDecodedBytesWithLengthPrefix(t *testing.T) {
	a, err := Sign(ObjectOf("exp", int64(testNow+9)), testKey, SignOptions{Encoding: "b64"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(a, ".")
	hr, _ := SegDecode(parts[0], "b64", false)
	pr, _ := SegDecode(parts[1], "b64", false)
	hSeg, _ := SegEncode(hr[:len(hr)-1], "b64", false)
	pSeg, _ := SegEncode(append(append([]byte{}, hr[len(hr)-1:]...), pr...), "b64", false)
	moved := hSeg + "." + pSeg + "." + parts[2]
	_, err = decodeAt(moved, testKey, testNow, DecodeOptions{})
	assertJWTErr(t, err)
}

// ---------------------------------------------------------------------------
// Fuzz sanity
// ---------------------------------------------------------------------------

func TestFuzzRandomCorruptionNeverAccepted(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	for _, mode := range []string{"sign", "encrypt", "nested"} {
		for _, enc := range []string{"sinhala", "b64"} {
			tok, err := Encode(map[string]any{"u": strings.Repeat("x", 20)}, testKey,
				EncodeOptions{Mode: mode, Encoding: enc, Now: fptr(testNow)})
			if err != nil {
				t.Fatal(err)
			}
			seen := map[rune]bool{}
			var chars []rune
			for _, r := range tok {
				if r != '.' && !seen[r] {
					seen[r] = true
					chars = append(chars, r)
				}
			}
			for iter := 0; iter < 150; iter++ {
				cur := []rune(tok)
				ops := 1 + rng.Intn(4)
				for k := 0; k < ops; k++ {
					op := rng.Float64()
					i := rng.Intn(len(cur))
					if op < 0.5 && cur[i] != '.' {
						cur[i] = chars[rng.Intn(len(chars))]
					} else if op < 0.75 {
						cur = append(cur[:i], cur[i+1:]...)
					} else {
						insert := chars[rng.Intn(len(chars))]
						cur = append(cur[:i], append([]rune{insert}, cur[i:]...)...)
					}
					if len(cur) == 0 {
						break
					}
				}
				bad := string(cur)
				if bad == tok {
					continue
				}
				_, err := decodeAt(bad, testKey, testNow, DecodeOptions{})
				if err == nil {
					t.Fatalf("mode=%s enc=%s iter=%d: corrupted token accepted", mode, enc, iter)
				}
				assertJWTErr(t, err)
			}
		}
	}
}

func TestFuzzMACAvAvalanche(t *testing.T) {
	base := bytes.Repeat([]byte("x"), 64)
	ref, err := macTag(testKey, "SMAC144", []byte("{}"), base)
	if err != nil {
		t.Fatal(err)
	}
	var diffs []int
	for i := 0; i < 64; i++ {
		for _, bit := range []uint{0, 7} {
			m := append([]byte(nil), base...)
			m[i] ^= 1 << bit
			other, err := macTag(testKey, "SMAC144", []byte("{}"), m)
			if err != nil {
				t.Fatal(err)
			}
			d := 0
			for j := range ref {
				x := ref[j] ^ other[j]
				for x != 0 {
					d += int(x & 1)
					x >>= 1
				}
			}
			diffs = append(diffs, d)
		}
	}
	sum := 0
	minD := 1000
	for _, d := range diffs {
		sum += d
		if d < minD {
			minD = d
		}
	}
	mean := float64(sum) / float64(len(diffs))
	if mean <= 0.4*144 || mean >= 0.6*144 {
		t.Fatalf("mean hamming distance = %v", mean)
	}
	if minD <= 40 {
		t.Fatalf("min hamming distance = %d", minD)
	}
}

func TestFuzzTagsUniquePerKeyAndMessage(t *testing.T) {
	tags := map[string]bool{}
	for _, k := range []*SinhaKey{testKey, testKey2} {
		for i := 0; i < 100; i++ {
			tag, err := macTag(k, "SMAC144", []byte("h"), []byte("p"+itoaInt(i)))
			if err != nil {
				t.Fatal(err)
			}
			tags[string(tag)] = true
		}
	}
	if len(tags) != 200 {
		t.Fatalf("unique tags = %d, want 200", len(tags))
	}
}

func itoaInt(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}

// Ensure some helpers are used and imports stay valid.
var (
	_ = utf8.RuneCountInString
	_ = iptr
)
