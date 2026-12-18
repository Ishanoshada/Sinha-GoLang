package jwt

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

// Token type markers and limits.
const (
	TypSigned     = "SJWT"
	TypEncrypted  = "SJWE"
	EncAlg        = "SAEAD"
	DefaultAlg    = "SMAC144"
	MaxTokenSize  = 64 * 1024
	MaxHeaderSize = 4 * 1024
)

// MACAlgs maps MAC algorithm names to tag length in Sinhala letters (4
// letters = 3 bytes).
var MACAlgs = map[string]int{"SMAC144": 24, "SMAC240": 40}

var reservedHeaders = map[string]bool{
	"alg": true, "typ": true, "enc": true, "kid": true, "cty": true,
}

var (
	macLabel = []byte("SINHA-JWT-v1\x00")
	adLabel  = []byte("SINHA-JWE-v1\x00")
)

// Token is the result of DecodeComplete.
type Token struct {
	Kind        string // "signed" | "encrypted" | "nested"
	Header      *Object
	Claims      *Object
	InnerHeader *Object
	KeyID       *string
}

func clockNow(now *float64) float64 {
	if now != nil {
		return *now
	}
	return float64(time.Now().UnixNano()) / 1e9
}

// NoExpiry may be passed as EncodeOptions.ExpiresIn / BuildClaimsOptions.ExpiresIn
// to omit the exp claim.
var NoExpiry = noExpiry{}

type noExpiry struct{}

func headerItems(headers any) ([]Item, error) {
	if headers == nil {
		return nil, nil
	}
	switch h := headers.(type) {
	case *Object:
		if h == nil {
			return nil, nil
		}
		return h.Items(), nil
	case map[string]any:
		keys := make([]string, 0, len(h))
		for k := range h {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]Item, 0, len(keys))
		for _, k := range keys {
			out = append(out, Item{k, h[k]})
		}
		return out, nil
	case map[string]string:
		keys := make([]string, 0, len(h))
		for k := range h {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]Item, 0, len(keys))
		for _, k := range keys {
			out = append(out, Item{k, h[k]})
		}
		return out, nil
	default:
		return nil, fmt.Errorf("headers must be a mapping")
	}
}

func formatStringList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = PyRepr(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func buildHeader(base *Object, key *SinhaKey, headers any, cty string) (*Object, error) {
	extra, err := headerItems(headers)
	if err != nil {
		return nil, err
	}
	if len(extra) > 0 {
		var bad []string
		for _, item := range extra {
			if reservedHeaders[item.Key] {
				bad = append(bad, item.Key)
			}
		}
		if len(bad) > 0 {
			sort.Strings(bad)
			return nil, fmt.Errorf("custom headers may not set reserved names: %s", formatStringList(bad))
		}
	}
	if key.kid != nil {
		base.Set("kid", *key.kid)
	}
	for _, item := range extra {
		base.Set(item.Key, item.Value)
	}
	if cty != "" {
		base.Set("cty", cty)
	}
	return base, nil
}

func payloadBytes(payload any) ([]byte, error) {
	switch p := payload.(type) {
	case *Object:
		if p == nil {
			return nil, errors.New("payload must be a mapping, str or bytes")
		}
		return jsonDumps(p)
	case map[string]any:
		return jsonDumps(ObjectFromMap(p))
	case map[string]string:
		m := make(map[string]any, len(p))
		for k, v := range p {
			m[k] = v
		}
		return jsonDumps(ObjectFromMap(m))
	case string:
		return []byte(p), nil
	case []byte:
		return p, nil
	default:
		return nil, errors.New("payload must be a mapping, str or bytes")
	}
}

func macTag(key *SinhaKey, alg string, headerRaw, payloadRaw []byte) ([]byte, error) {
	label := make([]byte, 0, len(macLabel)+len(alg)+1)
	label = append(label, macLabel...)
	label = append(label, alg...)
	label = append(label, 0)
	base, err := key.MacPrefix(label)
	if err != nil {
		return nil, err
	}
	h := base.Copy()
	if _, err := h.Update(core.U32BE(len(headerRaw))); err != nil {
		return nil, err
	}
	if _, err := h.Update(headerRaw); err != nil {
		return nil, err
	}
	if _, err := h.Update(payloadRaw); err != nil {
		return nil, err
	}
	return h.Digest(3 * MACAlgs[alg] / 4)
}

func splitToken(token string, counts []int, maxSize int) (string, []string, error) {
	if maxSize <= 0 {
		maxSize = MaxTokenSize
	}
	if utf8.RuneCountInString(token) > maxSize {
		return "", nil, newDecodeError("token exceeds maximum size")
	}
	enc, err := DetectEncoding(token)
	if err != nil {
		return "", nil, err
	}
	parts := strings.Split(token, ".")
	validCount := false
	for _, c := range counts {
		if len(parts) == c {
			validCount = true
			break
		}
	}
	if !validCount {
		countStrs := make([]string, len(counts))
		for i, c := range counts {
			countStrs[i] = fmt.Sprintf("%d", c)
		}
		return "", nil, newDecodeError(fmt.Sprintf("expected %s segments, got %d", strings.Join(countStrs, " or "), len(parts)))
	}
	for _, p := range parts {
		if p == "" {
			return "", nil, newDecodeError("empty token segment")
		}
	}
	return enc, parts, nil
}

func parseHeaderRaw(raw []byte) (*Object, error) {
	if len(raw) > MaxHeaderSize {
		return nil, newDecodeError("header too large")
	}
	header, err := jsonLoadsObject(raw, "header")
	if err != nil {
		return nil, err
	}
	if header.Has("crit") {
		return nil, newUnsupportedAlgorithmError("critical header extensions are not supported")
	}
	return header, nil
}

func parseHeader(seg, enc string) (*Object, error) {
	raw, err := SegDecode(seg, enc, false)
	if err != nil {
		return nil, err
	}
	return parseHeaderRaw(raw)
}

// ExtractBearer strictly pulls the token out of an Authorization: Bearer
// value.
func ExtractBearer(headerValue *string) (string, error) {
	if headerValue == nil {
		return "", newDecodeError("missing Authorization header")
	}
	parts := strings.Split(*headerValue, " ")
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" || parts[1] == "" {
		return "", newDecodeError("malformed Authorization header")
	}
	return parts[1], nil
}

// TokenType returns "signed" (3 segments) or "encrypted" (4) without any
// crypto verification.
func TokenType(token string) (string, error) {
	count := strings.Count(token, ".") + 1
	if count == 3 {
		return "signed", nil
	}
	if count == 4 {
		return "encrypted", nil
	}
	return "", newDecodeError("not a Sinhala-JWT (segment count)")
}

// SignOptions configures Sign.
type SignOptions struct {
	Alg      string
	Headers  any
	Encoding string
	cty      string
}

// Sign creates a signed token header.payload.mac (payload is readable).
func Sign(payload any, key any, opts ...SignOptions) (string, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	alg := o.Alg
	if alg == "" {
		alg = DefaultAlg
	}
	if _, ok := MACAlgs[alg]; !ok {
		return "", newUnsupportedAlgorithmError(fmt.Sprintf("unknown MAC algorithm %s", PyRepr(alg)))
	}
	enc := o.Encoding
	if enc == "" {
		enc = "sinhala"
	}
	if _, err := checkEncoding(enc); err != nil {
		return "", err
	}
	k, err := coerceKey(key)
	if err != nil {
		return "", err
	}
	payloadRaw, err := payloadBytes(payload)
	if err != nil {
		return "", err
	}
	if len(payloadRaw) == 0 {
		return "", errors.New("payload must not be empty")
	}
	base := NewObject().Set("alg", alg).Set("typ", TypSigned)
	header, err := buildHeader(base, k, o.Headers, o.cty)
	if err != nil {
		return "", err
	}
	headerRaw, err := jsonDumps(header)
	if err != nil {
		return "", err
	}
	tag, err := macTag(k, alg, headerRaw, payloadRaw)
	if err != nil {
		return "", err
	}
	hSeg, err := SegEncode(headerRaw, enc, false)
	if err != nil {
		return "", err
	}
	pSeg, err := SegEncode(payloadRaw, enc, false)
	if err != nil {
		return "", err
	}
	tSeg, err := SegEncode(tag, enc, true)
	if err != nil {
		return "", err
	}
	return hSeg + "." + pSeg + "." + tSeg, nil
}

// VerifySignatureOptions configures VerifySignature.
type VerifySignatureOptions struct {
	Algorithms any // nil means all MAC algorithms; string or []string accepted
	MaxSize    int
}

func allowedAlgorithms(value any) (map[string]bool, error) {
	if value == nil {
		out := map[string]bool{}
		for alg := range MACAlgs {
			out[alg] = true
		}
		return out, nil
	}
	set, ok := nameSet(value)
	if !ok {
		return nil, fmt.Errorf("algorithms must be a string or iterable of strings")
	}
	return set, nil
}

func verifySignatureInternal(token string, key any, allowed map[string]bool, maxSize int) (*Object, []byte, error) {
	enc, parts, err := splitToken(token, []int{3}, maxSize)
	if err != nil {
		return nil, nil, err
	}
	headerRaw, err := SegDecode(parts[0], enc, false)
	if err != nil {
		return nil, nil, err
	}
	header, err := parseHeaderRaw(headerRaw)
	if err != nil {
		return nil, nil, err
	}
	typ, _ := header.Get("typ")
	if typ != TypSigned {
		return nil, nil, newUnsupportedAlgorithmError("not a signed Sinhala-JWT (typ)")
	}
	algVal, _ := header.Get("alg")
	alg, isStr := algVal.(string)
	_, known := MACAlgs[alg]
	if !isStr || !known || !allowed[alg] {
		return nil, nil, newUnsupportedAlgorithmError("algorithm not accepted")
	}
	tag, err := SegDecode(parts[2], enc, true)
	if err != nil {
		return nil, nil, err
	}
	if len(tag) != 3*MACAlgs[alg]/4 {
		return nil, nil, newInvalidSignatureError("bad tag length")
	}
	payloadRaw, err := SegDecode(parts[1], enc, false)
	if err != nil {
		return nil, nil, err
	}
	candidates, err := resolveKeys(key, header)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	for _, candidate := range candidates {
		expected, err := macTag(candidate, alg, headerRaw, payloadRaw)
		if err != nil {
			return nil, nil, err
		}
		if subtle.ConstantTimeCompare(expected, tag) == 1 {
			ok = true
		}
	}
	if !ok {
		return nil, nil, newInvalidSignatureError("signature verification failed")
	}
	return header, payloadRaw, nil
}

// VerifySignature verifies the MAC of a signed token and returns
// (header, payload bytes).
func VerifySignature(token string, key any, opts ...VerifySignatureOptions) (*Object, []byte, error) {
	var o VerifySignatureOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	allowed, err := allowedAlgorithms(o.Algorithms)
	if err != nil {
		return nil, nil, err
	}
	return verifySignatureInternal(token, key, allowed, o.MaxSize)
}

// EncryptOptions configures Encrypt.
type EncryptOptions struct {
	Headers  any
	Encoding string
	cty      string
}

// Encrypt creates an encrypted token header.nonce.ciphertext.tag (payload is
// secret).
func Encrypt(payload any, key any, opts ...EncryptOptions) (string, error) {
	var o EncryptOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	enc := o.Encoding
	if enc == "" {
		enc = "sinhala"
	}
	if _, err := checkEncoding(enc); err != nil {
		return "", err
	}
	k, err := coerceKey(key)
	if err != nil {
		return "", err
	}
	base := NewObject().Set("alg", "dir").Set("enc", EncAlg).Set("typ", TypEncrypted)
	header, err := buildHeader(base, k, o.Headers, o.cty)
	if err != nil {
		return "", err
	}
	headerRaw, err := jsonDumps(header)
	if err != nil {
		return "", err
	}
	data, err := payloadBytes(payload)
	if err != nil {
		return "", err
	}
	framedLen := cipher.PayloadLen(len(data))
	framed := make([]byte, 4, framedLen)
	binary.BigEndian.PutUint32(framed[:4], uint32(len(data)))
	framed = append(framed, data...)
	for len(framed) < framedLen {
		framed = append(framed, 0)
	}
	nonce, err := core.RandomBytes(16)
	if err != nil {
		return "", err
	}
	ad := make([]byte, 0, len(adLabel)+len(headerRaw))
	ad = append(ad, adLabel...)
	ad = append(ad, headerRaw...)
	ct, tag := cipher.Wrap(k.EncKey(), nonce, ad, framed, false)
	hSeg, err := SegEncode(headerRaw, enc, false)
	if err != nil {
		return "", err
	}
	nSeg, err := SegEncode(nonce, enc, false)
	if err != nil {
		return "", err
	}
	cSeg, err := SegEncode(ct, enc, true)
	if err != nil {
		return "", err
	}
	tSeg, err := SegEncode(tag, enc, false)
	if err != nil {
		return "", err
	}
	return hSeg + "." + nSeg + "." + cSeg + "." + tSeg, nil
}

// DecryptOptions configures Decrypt.
type DecryptOptions struct {
	MaxSize int
}

func decryptInternal(token string, key any, maxSize int) (*Object, []byte, error) {
	enc, parts, err := splitToken(token, []int{4}, maxSize)
	if err != nil {
		return nil, nil, err
	}
	headerRaw, err := SegDecode(parts[0], enc, false)
	if err != nil {
		return nil, nil, err
	}
	header, err := parseHeaderRaw(headerRaw)
	if err != nil {
		return nil, nil, err
	}
	typ, _ := header.Get("typ")
	encName, _ := header.Get("enc")
	alg, _ := header.Get("alg")
	if typ != TypEncrypted || encName != EncAlg || alg != "dir" {
		return nil, nil, newUnsupportedAlgorithmError("not an encrypted Sinhala-JWT (typ/enc/alg)")
	}
	nonce, err := SegDecode(parts[1], enc, false)
	if err != nil {
		return nil, nil, err
	}
	ct, err := SegDecode(parts[2], enc, true)
	if err != nil {
		return nil, nil, err
	}
	tag, err := SegDecode(parts[3], enc, false)
	if err != nil {
		return nil, nil, err
	}
	if len(nonce) != 16 || len(tag) != 16 || len(ct) < 64 || len(ct)%3 != 0 {
		return nil, nil, newDecodeError("bad nonce/tag/ciphertext length")
	}
	ad := make([]byte, 0, len(adLabel)+len(headerRaw))
	ad = append(ad, adLabel...)
	ad = append(ad, headerRaw...)
	candidates, err := resolveKeys(key, header)
	if err != nil {
		return nil, nil, err
	}
	var result []byte
	ok := false
	for _, candidate := range candidates {
		plain, expect := cipher.Wrap(candidate.EncKey(), nonce, ad, ct, true)
		if subtle.ConstantTimeCompare(tag, expect) == 1 {
			ok = true
			result = plain
			break
		}
	}
	if !ok || result == nil {
		return nil, nil, newDecryptionError("decryption failed (wrong key or tampered token)")
	}
	size := uint64(binary.BigEndian.Uint32(result[:4]))
	if 4+size > uint64(len(result)) || !allZeroBytes(result[4+size:]) || len(ct) != cipher.PayloadLen(int(size)) {
		return nil, nil, newDecryptionError("malformed plaintext frame")
	}
	out := make([]byte, size)
	copy(out, result[4:4+size])
	return header, out, nil
}

func allZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// Decrypt authenticates and decrypts an encrypted token, returning
// (header, plaintext).
func Decrypt(token string, key any, opts ...DecryptOptions) (*Object, []byte, error) {
	var o DecryptOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return decryptInternal(token, key, o.MaxSize)
}

// newJTI returns 16 Sinhala letters from 12 random bytes.
func newJTI() (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return encoding.ToLetters(raw)
}

// BuildClaimsOptions configures BuildClaims.
type BuildClaimsOptions struct {
	ExpiresIn any // nil => 3600; NoExpiry => omit; otherwise duration
	NotBefore any
	IssuedAt  *bool
	Issuer    *string
	Audience  any
	Subject   *string
	JTI       any
	Now       *float64
}

// BuildClaims merges registered claims into claims (explicit entries always
// win). A nil options pointer uses the reference defaults (expires_in=3600,
// issued_at=true).
func BuildClaims(claims any, opts ...*BuildClaimsOptions) (*Object, error) {
	var o BuildClaimsOptions
	if len(opts) > 0 && opts[0] != nil {
		o = *opts[0]
	}
	var out *Object
	switch c := claims.(type) {
	case nil:
		out = NewObject()
	case *Object:
		if c == nil {
			out = NewObject()
		} else {
			out = c.Clone()
		}
	case map[string]any:
		out = ObjectFromMap(c)
	case map[string]string:
		m := make(map[string]any, len(c))
		for k, v := range c {
			m[k] = v
		}
		out = ObjectFromMap(m)
	default:
		return nil, fmt.Errorf("claims must be a mapping")
	}
	t := clockNow(o.Now)
	issuedAt := true
	if o.IssuedAt != nil {
		issuedAt = *o.IssuedAt
	}
	if issuedAt {
		out.SetDefault("iat", int64(t))
	}
	expiresIn := o.ExpiresIn
	if expiresIn == nil {
		expiresIn = 3600
	}
	if _, isNo := expiresIn.(noExpiry); !isNo {
		seconds, err := ParseDuration(expiresIn)
		if err != nil {
			return nil, err
		}
		out.SetDefault("exp", int64(t+seconds))
	}
	if o.NotBefore != nil {
		seconds, err := ParseDuration(o.NotBefore)
		if err != nil {
			return nil, err
		}
		out.SetDefault("nbf", int64(t+seconds))
	}
	if o.Issuer != nil {
		out.SetDefault("iss", *o.Issuer)
	}
	if o.Audience != nil {
		out.SetDefault("aud", o.Audience)
	}
	if o.Subject != nil {
		out.SetDefault("sub", *o.Subject)
	}
	if o.JTI != nil {
		switch j := o.JTI.(type) {
		case bool:
			if j {
				jti, err := newJTI()
				if err != nil {
					return nil, err
				}
				out.SetDefault("jti", jti)
			}
		case string:
			if j != "" {
				out.SetDefault("jti", j)
			}
		default:
			truthy := true
			if j == nil {
				truthy = false
			}
			if truthy {
				jti, err := newJTI()
				if err != nil {
					return nil, err
				}
				out.SetDefault("jti", jti)
			}
		}
	}
	return out, nil
}

// EncodeOptions configures Encode.
type EncodeOptions struct {
	Mode          string
	EncryptionKey any
	ExpiresIn     any
	NotBefore     any
	IssuedAt      *bool
	Issuer        *string
	Audience      any
	Subject       *string
	JTI           any
	Headers       any
	Alg           string
	Encoding      string
	Now           *float64
}

// Encode issues a token in mode "sign", "encrypt" or "nested".
func Encode(claims any, key any, opts ...EncodeOptions) (string, error) {
	var o EncodeOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	mode := o.Mode
	if mode == "" {
		mode = "sign"
	}
	if mode != "sign" && mode != "encrypt" && mode != "nested" {
		return "", errors.New("mode must be 'sign', 'encrypt' or 'nested'")
	}
	alg := o.Alg
	if alg == "" {
		alg = DefaultAlg
	}
	enc := o.Encoding
	if enc == "" {
		enc = "sinhala"
	}
	body, err := BuildClaims(claims, &BuildClaimsOptions{
		ExpiresIn: o.ExpiresIn, NotBefore: o.NotBefore, IssuedAt: o.IssuedAt,
		Issuer: o.Issuer, Audience: o.Audience, Subject: o.Subject, JTI: o.JTI, Now: o.Now,
	})
	if err != nil {
		return "", err
	}
	switch mode {
	case "sign":
		return Sign(body, key, SignOptions{Alg: alg, Headers: o.Headers, Encoding: enc})
	case "encrypt":
		return Encrypt(body, key, EncryptOptions{Headers: o.Headers, Encoding: enc})
	default:
		inner, err := Sign(body, key, SignOptions{Alg: alg, Encoding: "b64"})
		if err != nil {
			return "", err
		}
		encKey := key
		if o.EncryptionKey != nil {
			encKey = o.EncryptionKey
		}
		return Encrypt(inner, encKey, EncryptOptions{Headers: o.Headers, Encoding: enc, cty: TypSigned})
	}
}

// DecodeOptions configures DecodeComplete and Decode.
type DecodeOptions struct {
	EncryptionKey any
	Accept        any // nil => all; string or []string
	Algorithms    any // nil => all MAC algorithms; string or []string
	Issuer        any
	Audience      any
	Subject       *string
	Required      []string
	RequireExp    *bool
	Leeway        any
	MaxAge        any
	Now           *float64
	Revocations   RevocationChecker
	MaxSize       int
}

// DecodeComplete verifies/decrypts token, validates claims, and returns a
// Token. Any failure returns a JWTError subclass.
func DecodeComplete(token string, key any, opts ...DecodeOptions) (*Token, error) {
	var o DecodeOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	maxSize := o.MaxSize
	if maxSize <= 0 {
		maxSize = MaxTokenSize
	}
	allowed := map[string]bool{"signed": true, "encrypted": true, "nested": true}
	if o.Accept != nil {
		set, ok := nameSet(o.Accept)
		if !ok {
			return nil, fmt.Errorf("accept must be a string or iterable of strings")
		}
		allowed = set
	}
	algSet, err := allowedAlgorithms(o.Algorithms)
	if err != nil {
		return nil, err
	}
	kindGuess, err := TokenType(token)
	if err != nil {
		return nil, err
	}
	var innerHeader *Object
	var header *Object
	var raw []byte
	kind := ""
	if kindGuess == "signed" {
		if !allowed["signed"] {
			return nil, newUnsupportedAlgorithmError("signed tokens are not accepted here")
		}
		header, raw, err = verifySignatureInternal(token, key, algSet, maxSize)
		if err != nil {
			return nil, err
		}
		kind = "signed"
	} else {
		if !allowed["encrypted"] && !allowed["nested"] {
			return nil, newUnsupportedAlgorithmError("encrypted tokens are not accepted here")
		}
		encKey := key
		if o.EncryptionKey != nil {
			encKey = o.EncryptionKey
		}
		outer, plain, err := decryptInternal(token, encKey, maxSize)
		if err != nil {
			return nil, err
		}
		cty, _ := outer.Get("cty")
		if cty == TypSigned {
			if !allowed["nested"] {
				return nil, newUnsupportedAlgorithmError("nested tokens are not accepted here")
			}
			innerToken, err := decodeUTF8Strict(plain)
			if err != nil {
				return nil, newDecodeError("nested token is not UTF-8")
			}
			innerHeader, raw, err = verifySignatureInternal(innerToken, key, algSet, maxSize)
			if err != nil {
				return nil, err
			}
			header = outer
			kind = "nested"
		} else {
			if !allowed["encrypted"] {
				return nil, newUnsupportedAlgorithmError("encrypted-only tokens are not accepted here")
			}
			header = outer
			raw = plain
			kind = "encrypted"
		}
	}
	claims, err := jsonLoadsObject(raw, "claims")
	if err != nil {
		return nil, err
	}
	requireExp := true
	if o.RequireExp != nil {
		requireExp = *o.RequireExp
	}
	leeway := 0.0
	if o.Leeway != nil {
		leeway, err = ParseDuration(o.Leeway)
		if err != nil {
			return nil, err
		}
	}
	var maxAge *float64
	if o.MaxAge != nil {
		parsed, err := ParseDuration(o.MaxAge)
		if err != nil {
			return nil, err
		}
		maxAge = &parsed
	}
	if err := ValidateClaims(claims, ValidateOptions{
		Now:        clockNow(o.Now),
		Leeway:     leeway,
		Issuer:     o.Issuer,
		Audience:   o.Audience,
		Subject:    o.Subject,
		Required:   o.Required,
		MaxAge:     maxAge,
		RequireExp: requireExp,
	}); err != nil {
		return nil, err
	}
	if o.Revocations != nil {
		for _, name := range []string{"jti", "fam"} {
			if v, ok := claims.Get(name); ok {
				if ident, isStr := v.(string); isStr && o.Revocations.IsRevoked(ident) {
					return nil, newRevokedTokenError("token has been revoked")
				}
			}
		}
	}
	kidSource := header
	if innerHeader != nil {
		kidSource = innerHeader
	}
	var keyID *string
	if kv, ok := kidSource.Get("kid"); ok {
		if s, isStr := kv.(string); isStr {
			copyStr := s
			keyID = &copyStr
		}
	}
	return &Token{Kind: kind, Header: header, Claims: claims, InnerHeader: innerHeader, KeyID: keyID}, nil
}

// Decode is like DecodeComplete but returns just the claims object.
func Decode(token string, key any, opts ...DecodeOptions) (*Object, error) {
	tok, err := DecodeComplete(token, key, opts...)
	if err != nil {
		return nil, err
	}
	return tok.Claims, nil
}

// InspectUnverified peeks at the header (and, for signed tokens, claims)
// WITHOUT trusting them.
func InspectUnverified(token string) (*Object, error) {
	enc, parts, err := splitToken(token, []int{3, 4}, MaxTokenSize)
	if err != nil {
		return nil, err
	}
	header, err := parseHeader(parts[0], enc)
	if err != nil {
		return nil, err
	}
	info := NewObject().Set("encoding", enc).Set("header", header).Set("verified", false)
	if len(parts) == 3 {
		claims, err := func() (*Object, error) {
			raw, err := SegDecode(parts[1], enc, false)
			if err != nil {
				return nil, err
			}
			return jsonLoadsObject(raw, "claims")
		}()
		if err != nil {
			info.Set("claims", nil)
		} else {
			info.Set("claims", claims)
		}
	}
	return info, nil
}

// Recode re-encodes a token as "sinhala" or "b64" without any key.
func Recode(token string, encodingName string) (string, error) {
	if _, err := checkEncoding(encodingName); err != nil {
		return "", err
	}
	enc, parts, err := splitToken(token, []int{3, 4}, MaxTokenSize)
	if err != nil {
		return "", err
	}
	if enc == encodingName {
		return token, nil
	}
	var exact []bool
	if len(parts) == 3 {
		exact = []bool{false, false, true}
	} else {
		exact = []bool{false, false, true, false}
	}
	raws := make([][]byte, len(parts))
	for i, p := range parts {
		raws[i], err = SegDecode(p, enc, exact[i])
		if err != nil {
			return "", err
		}
	}
	out := make([]string, len(parts))
	for i, r := range raws {
		out[i], err = SegEncode(r, encodingName, exact[i])
		if err != nil {
			return "", err
		}
	}
	return strings.Join(out, "."), nil
}
