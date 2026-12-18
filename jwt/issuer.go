package jwt

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// JWTOptions configures a SinhaJWT issuer/verifier.
type JWTOptions struct {
	EncryptionKey any
	Mode          string
	Issuer        *string
	Audience      *string
	Leeway        any
	AccessTTL     any
	RefreshTTL    any
	FamilyTTL     any
	Algorithm     string
	Encoding      string
	Revocations   *RevocationList
	Clock         func() float64
}

// TokenPair is an access + refresh token pair in one family.
type TokenPair struct {
	Access           string
	Refresh          string
	Family           string
	AccessExpiresAt  int64
	RefreshExpiresAt int64
}

// SinhaJWT is a configured issuer/verifier: issue, verify, refresh, revoke.
type SinhaJWT struct {
	key           any
	encryptionKey any
	mode          string
	issuer        *string
	audience      *string
	leeway        any
	accessTTL     any
	refreshTTL    any
	familyTTL     any
	algorithm     string
	encoding      string
	clock         func() float64
	revocations   *RevocationList
}

func systemClock() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

// NewSinhaJWT creates an issuer/verifier. A nil options pointer uses the
// reference defaults.
func NewSinhaJWT(key any, opts ...*JWTOptions) (*SinhaJWT, error) {
	var o JWTOptions
	if len(opts) > 0 && opts[0] != nil {
		o = *opts[0]
	}
	if _, err := coerceKey(key); err != nil {
		return nil, err
	}
	mode := o.Mode
	if mode == "" {
		mode = "sign"
	}
	if o.Leeway == nil {
		o.Leeway = 0
	}
	if o.AccessTTL == nil {
		o.AccessTTL = "15m"
	}
	if o.RefreshTTL == nil {
		o.RefreshTTL = "7d"
	}
	if o.FamilyTTL == nil {
		o.FamilyTTL = "30d"
	}
	alg := o.Algorithm
	if alg == "" {
		alg = DefaultAlg
	}
	encoding := o.Encoding
	if encoding == "" {
		encoding = "sinhala"
	}
	clock := o.Clock
	if clock == nil {
		clock = systemClock
	}
	revocations := o.Revocations
	if revocations == nil {
		revocations = NewRevocationList(RevocationOptions{Clock: clock})
	}
	return &SinhaJWT{
		key:           key,
		encryptionKey: o.EncryptionKey,
		mode:          mode,
		issuer:        o.Issuer,
		audience:      o.Audience,
		leeway:        o.Leeway,
		accessTTL:     o.AccessTTL,
		refreshTTL:    o.RefreshTTL,
		familyTTL:     o.FamilyTTL,
		algorithm:     alg,
		encoding:      encoding,
		clock:         clock,
		revocations:   revocations,
	}, nil
}

func (s *SinhaJWT) now() float64 { return s.clock() }

func claimsObjectCopy(claims any) (*Object, error) {
	switch c := claims.(type) {
	case nil:
		return NewObject(), nil
	case *Object:
		if c == nil {
			return NewObject(), nil
		}
		return c.Clone(), nil
	case map[string]any:
		return ObjectFromMap(c), nil
	case map[string]string:
		m := make(map[string]any, len(c))
		for k, v := range c {
			m[k] = v
		}
		return ObjectFromMap(m), nil
	default:
		return nil, fmt.Errorf("claims must be a mapping")
	}
}

// IssueOptions configures SinhaJWT.Issue.
type IssueOptions struct {
	TTL       any // nil uses the configured access TTL
	Audience  any // nil uses the configured audience
	TokenUse  *string
	NotBefore any
	JTI       any // nil defaults to true (random jti)
	Headers   any
}

// Issue issues a single token for subject.
func (s *SinhaJWT) Issue(subject *string, claims any, opts ...IssueOptions) (string, error) {
	var o IssueOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	body, err := claimsObjectCopy(claims)
	if err != nil {
		return "", err
	}
	if o.TokenUse != nil {
		body.SetDefault("use", *o.TokenUse)
	}
	ttl := o.TTL
	if ttl == nil {
		ttl = s.accessTTL
	}
	var audience any
	if o.Audience != nil {
		audience = o.Audience
	} else if s.audience != nil {
		audience = *s.audience
	}
	jti := o.JTI
	if jti == nil {
		jti = true
	}
	nowVal := s.now()
	return Encode(body, s.key, EncodeOptions{
		Mode:          s.mode,
		EncryptionKey: s.encryptionKey,
		ExpiresIn:     ttl,
		NotBefore:     o.NotBefore,
		Issuer:        s.issuer,
		Audience:      audience,
		Subject:       subject,
		JTI:           jti,
		Headers:       o.Headers,
		Alg:           s.algorithm,
		Encoding:      s.encoding,
		Now:           &nowVal,
	})
}

// IssuePairOptions configures SinhaJWT.IssuePair.
type IssuePairOptions struct {
	Family      *string
	FamilyStart *float64
}

// IssuePair issues an access + refresh token pair in one family.
func (s *SinhaJWT) IssuePair(subject string, claims any, opts ...IssuePairOptions) (*TokenPair, error) {
	var o IssuePairOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	fam := ""
	if o.Family != nil {
		fam = *o.Family
	}
	if fam == "" {
		randomFam, err := newJTI()
		if err != nil {
			return nil, err
		}
		fam = randomFam
	}
	nowF := s.now()
	nowI := int64(nowF)
	base, err := claimsObjectCopy(claims)
	if err != nil {
		return nil, err
	}
	base.Set("fam", fam)
	if o.FamilyStart != nil {
		base.Set("fiat", int64(*o.FamilyStart))
	} else {
		base.Set("fiat", nowI)
	}
	access, err := s.Issue(&subject, base, IssueOptions{TokenUse: strPtr("access")})
	if err != nil {
		return nil, err
	}
	refresh, err := s.Issue(&subject, base, IssueOptions{TTL: s.refreshTTL, TokenUse: strPtr("refresh")})
	if err != nil {
		return nil, err
	}
	accessSecs, err := ParseDuration(s.accessTTL)
	if err != nil {
		return nil, err
	}
	refreshSecs, err := ParseDuration(s.refreshTTL)
	if err != nil {
		return nil, err
	}
	return &TokenPair{
		Access:           access,
		Refresh:          refresh,
		Family:           fam,
		AccessExpiresAt:  nowI + int64(accessSecs),
		RefreshExpiresAt: nowI + int64(refreshSecs),
	}, nil
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

// VerifyOptions configures SinhaJWT.VerifyComplete and Verify.
type VerifyOptions struct {
	Audience        any
	Subject         *string
	TokenUse        *string
	Required        []string
	MaxAge          any
	Once            bool
	CheckRevocation *bool
	Accept          any
}

// VerifyComplete verifies a token and returns the full Token.
func (s *SinhaJWT) VerifyComplete(token string, opts ...VerifyOptions) (*Token, error) {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	checkRev := true
	if o.CheckRevocation != nil {
		checkRev = *o.CheckRevocation
	}
	accept := o.Accept
	if accept == nil {
		switch s.mode {
		case "sign":
			accept = []string{"signed"}
		case "encrypt":
			accept = []string{"encrypted"}
		case "nested":
			accept = []string{"nested"}
		default:
			accept = []string{"signed", "encrypted", "nested"}
		}
	}
	required := append([]string(nil), o.Required...)
	if o.Once {
		required = append(required, "jti")
	}
	var audience any
	if o.Audience != nil {
		audience = o.Audience
	} else if s.audience != nil {
		audience = *s.audience
	}
	var issuer any
	if s.issuer != nil {
		issuer = *s.issuer
	}
	nowVal := s.now()
	dec := DecodeOptions{
		EncryptionKey: s.encryptionKey,
		Accept:        accept,
		Issuer:        issuer,
		Audience:      audience,
		Subject:       o.Subject,
		Required:      required,
		Leeway:        s.leeway,
		MaxAge:        o.MaxAge,
		Now:           &nowVal,
	}
	if checkRev {
		dec.Revocations = s.revocations
	}
	tok, err := DecodeComplete(token, s.key, dec)
	if err != nil {
		return nil, err
	}
	if o.Once && checkRev {
		if famVal, ok := tok.Claims.Get("fam"); ok {
			if fam, isStr := famVal.(string); isStr && s.revocations.IsRevoked(fam) {
				return nil, newRevokedTokenError("token has been revoked")
			}
		}
	}
	useVal, hasUse := tok.Claims.Get("use")
	if o.TokenUse == nil {
		if use, isStr := useVal.(string); hasUse && isStr && use == "refresh" {
			return nil, newInvalidClaimError("refresh tokens cannot be used here")
		}
	} else if *o.TokenUse != "any" {
		use, isStr := useVal.(string)
		if !hasUse || !isStr || use != *o.TokenUse {
			return nil, newInvalidClaimError(fmt.Sprintf("token is not a %s token", PyRepr(*o.TokenUse)))
		}
	}
	if o.Once {
		var until *float64
		if expVal, ok := tok.Claims.Get("exp"); ok {
			if f, isNum := numericValue(expVal); isNum && !math.IsNaN(f) && !math.IsInf(f, 0) {
				until = &f
			}
		}
		jtiVal, _ := tok.Claims.Get("jti")
		jti, _ := jtiVal.(string)
		consumed, err := s.revocations.Consume("once:"+jti, until)
		if err != nil {
			return nil, err
		}
		if !consumed {
			return nil, newReplayError("one-time token was already used")
		}
	}
	return tok, nil
}

// Verify verifies a token and returns just its claims.
func (s *SinhaJWT) Verify(token string, opts ...VerifyOptions) (*Object, error) {
	tok, err := s.VerifyComplete(token, opts...)
	if err != nil {
		return nil, err
	}
	return tok.Claims, nil
}

// RevokeOptions configures SinhaJWT.Revoke.
type RevokeOptions struct {
	Family bool
}

// Revoke revokes a token (verified first) by jti, or its whole family, or
// revokes an id directly.
func (s *SinhaJWT) Revoke(tokenOrJTI string, opts ...RevokeOptions) error {
	var o RevokeOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if strings.Contains(tokenOrJTI, ".") {
		tok, err := s.VerifyComplete(tokenOrJTI, VerifyOptions{TokenUse: strPtr("any"), CheckRevocation: boolPtr(false)})
		if err != nil {
			return err
		}
		name := "jti"
		if o.Family {
			name = "fam"
		}
		identVal, ok := tok.Claims.Get(name)
		ident, isStr := identVal.(string)
		if !ok || !isStr {
			return newInvalidClaimError("token has no jti/fam to revoke")
		}
		if o.Family {
			until, err := s.familyUntil(tok.Claims)
			if err != nil {
				return err
			}
			return s.revocations.Revoke(ident, until)
		}
		var until *float64
		if expVal, ok := tok.Claims.Get("exp"); ok {
			if f, isNum := numericValue(expVal); isNum && !math.IsNaN(f) && !math.IsInf(f, 0) {
				until = &f
			}
		}
		return s.revocations.Revoke(ident, until)
	}
	return s.revocations.Revoke(tokenOrJTI, nil)
}

// RevokeFamily revokes every token of a family, kept until the family
// lifetime is over.
func (s *SinhaJWT) RevokeFamily(family string) error {
	famTTL, err := ParseDuration(s.familyTTL)
	if err != nil {
		return err
	}
	refTTL, err := ParseDuration(s.refreshTTL)
	if err != nil {
		return err
	}
	leeway, err := ParseDuration(s.leeway)
	if err != nil {
		return err
	}
	until := s.now() + famTTL + refTTL + leeway
	return s.revocations.Revoke(family, &until)
}

func (s *SinhaJWT) familyUntil(claims *Object) (*float64, error) {
	fiatVal, ok := claims.Get("fiat")
	if !ok {
		return nil, nil
	}
	if _, isBool := fiatVal.(bool); isBool {
		return nil, nil
	}
	fiat, isNum := numericValue(fiatVal)
	if !isNum {
		return nil, nil
	}
	famTTL, err := ParseDuration(s.familyTTL)
	if err != nil {
		return nil, err
	}
	refTTL, err := ParseDuration(s.refreshTTL)
	if err != nil {
		return nil, err
	}
	accTTL, err := ParseDuration(s.accessTTL)
	if err != nil {
		return nil, err
	}
	leeway, err := ParseDuration(s.leeway)
	if err != nil {
		return nil, err
	}
	until := fiat + famTTL + refTTL + accTTL + leeway
	return &until, nil
}

var refreshReserved = map[string]bool{
	"iat": true, "exp": true, "nbf": true, "iss": true, "aud": true,
	"sub": true, "jti": true, "use": true, "fam": true, "fiat": true,
}

// Refresh rotates a refresh token and returns a fresh pair in the same
// family. Reuse of an already-used refresh token revokes the family and
// returns ReplayError.
func (s *SinhaJWT) Refresh(refreshToken string, claims ...any) (*TokenPair, error) {
	var claimsIn any
	if len(claims) > 0 {
		claimsIn = claims[0]
	}
	tok, err := s.VerifyComplete(refreshToken, VerifyOptions{TokenUse: strPtr("refresh"), CheckRevocation: boolPtr(false)})
	if err != nil {
		return nil, err
	}
	c := tok.Claims
	jtiVal, _ := c.Get("jti")
	famVal, _ := c.Get("fam")
	subVal, _ := c.Get("sub")
	jti, jtiOK := jtiVal.(string)
	fam, famOK := famVal.(string)
	sub, subOK := subVal.(string)
	if !jtiOK || !famOK || !subOK {
		return nil, newInvalidClaimError("refresh token lacks jti/fam/sub")
	}
	if s.revocations.IsRevoked(fam) {
		return nil, newRevokedTokenError("token family has been revoked")
	}
	fiatVal, hasFiat := c.Get("fiat")
	if !hasFiat {
		return nil, newInvalidClaimError("refresh token lacks 'fiat'")
	}
	if _, isBool := fiatVal.(bool); isBool {
		return nil, newInvalidClaimError("refresh token lacks 'fiat'")
	}
	fiat, isNum := numericValue(fiatVal)
	if !isNum || math.IsNaN(fiat) || math.IsInf(fiat, 0) {
		return nil, newInvalidClaimError("refresh token lacks 'fiat'")
	}
	famTTL, err := ParseDuration(s.familyTTL)
	if err != nil {
		return nil, err
	}
	if s.now()-fiat >= famTTL {
		return nil, newExpiredTokenError("session lifetime exceeded; log in again")
	}
	var until *float64
	if expVal, ok := c.Get("exp"); ok {
		if f, isN := numericValue(expVal); isN && !math.IsNaN(f) && !math.IsInf(f, 0) {
			until = &f
		}
	}
	consumed, err := s.revocations.Consume(jti, until)
	if err != nil {
		return nil, err
	}
	if !consumed {
		famUntil, err := s.familyUntil(c)
		if err != nil {
			return nil, err
		}
		if err := s.revocations.Revoke(fam, famUntil); err != nil {
			return nil, err
		}
		return nil, newReplayError("refresh token reuse detected; family revoked")
	}
	carry := NewObject()
	for _, item := range c.Items() {
		if refreshReserved[item.Key] {
			continue
		}
		carry.Set(item.Key, item.Value)
	}
	extra, err := claimsObjectCopy(claimsIn)
	if err != nil {
		return nil, err
	}
	for _, item := range extra.Items() {
		carry.Set(item.Key, item.Value)
	}
	return s.IssuePair(sub, carry, IssuePairOptions{Family: &fam, FamilyStart: &fiat})
}

// Peek returns unverified header/claims (debugging only).
func (s *SinhaJWT) Peek(token string) (*Object, error) { return InspectUnverified(token) }

var _ = errors.New
