package jwt

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var durationUnits = map[string]float64{
	"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800,
}

var durationPart = regexp.MustCompile(`(\d+(?:\.\d+)?)([smhdw]?)`)

// numericValue converts a JSON/Go numeric value to float64. It reports false
// for bools and non-numbers.
func numericValue(value any) (float64, bool) {
	switch v := value.(type) {
	case int:
		return float64(v), true
	case int8:
		return float64(v), true
	case int16:
		return float64(v), true
	case int32:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint:
		return float64(v), true
	case uint8:
		return float64(v), true
	case uint16:
		return float64(v), true
	case uint32:
		return float64(v), true
	case uint64:
		return float64(v), true
	case float32:
		return float64(v), true
	case float64:
		return v, true
	case json.Number:
		f, err := strconv.ParseFloat(string(v), 64)
		if err != nil {
			return 0, true
		}
		return f, true
	case *big.Int:
		if v == nil {
			return 0, false
		}
		f, _ := new(big.Float).SetInt(v).Float64()
		return f, true
	case big.Int:
		f, _ := new(big.Float).SetInt(&v).Float64()
		return f, true
	}
	return 0, false
}

// ParseDuration returns seconds from 900, "15m", "1h30m", "7d", etc.
func ParseDuration(value any) (float64, error) {
	if _, isBool := value.(bool); isBool {
		return 0, fmt.Errorf("duration must not be a bool")
	}
	var seconds float64
	switch v := value.(type) {
	case string:
		text := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(v)), " ", "")
		if text == "" {
			return 0, fmt.Errorf("invalid duration %s", PyRepr(v))
		}
		matches := durationPart.FindAllStringSubmatchIndex(text, -1)
		pos := 0
		total := 0.0
		for _, m := range matches {
			if m[0] != pos {
				return 0, fmt.Errorf("invalid duration %s", PyRepr(v))
			}
			pos = m[1]
			num, err := strconv.ParseFloat(text[m[2]:m[3]], 64)
			if err != nil {
				return 0, fmt.Errorf("invalid duration %s", PyRepr(v))
			}
			unit := "s"
			if m[4] >= 0 && m[5] > m[4] {
				unit = text[m[4]:m[5]]
			}
			mult, ok := durationUnits[unit]
			if !ok {
				mult = 1
			}
			total += num * mult
		}
		if pos != len(text) || len(matches) == 0 {
			return 0, fmt.Errorf("invalid duration %s", PyRepr(v))
		}
		seconds = total
	default:
		f, ok := numericValue(value)
		if !ok {
			typeName := fmt.Sprintf("%T", value)
			if value == nil {
				typeName = "NoneType"
			}
			return 0, fmt.Errorf("unsupported duration type %s", typeName)
		}
		seconds = f
	}
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0 {
		return 0, fmt.Errorf("duration must be a finite, non-negative number")
	}
	return seconds, nil
}

func claimNumber(claims *Object, name string) (value float64, present bool, err error) {
	raw, ok := claims.Get(name)
	if !ok {
		return 0, false, nil
	}
	f, isNum := numericValue(raw)
	if !isNum || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, true, newInvalidClaimError(fmt.Sprintf("claim %s must be a finite NumericDate", PyRepr(name)))
	}
	return f, true, nil
}

func expectStringClaim(claims *Object, name string) (string, bool, error) {
	raw, ok := claims.Get(name)
	if !ok {
		return "", false, nil
	}
	s, isStr := raw.(string)
	if !isStr {
		return "", true, newInvalidClaimError(fmt.Sprintf("claim %s must be a string", PyRepr(name)))
	}
	return s, true, nil
}

// ValidateOptions configures ValidateClaims.
type ValidateOptions struct {
	Now        float64
	Leeway     float64
	Issuer     any // nil, string, or []string
	Audience   any // nil, string, or []string
	Subject    *string
	Required   []string
	MaxAge     *float64
	RequireExp bool
}

func nameSet(value any) (map[string]bool, bool) {
	if value == nil {
		return nil, false
	}
	switch v := value.(type) {
	case string:
		return map[string]bool{v: true}, true
	case []string:
		out := map[string]bool{}
		for _, s := range v {
			out[s] = true
		}
		return out, true
	case []any:
		out := map[string]bool{}
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out[s] = true
		}
		return out, true
	}
	return nil, false
}

// ValidateClaims validates registered claims, raising a specific
// InvalidClaimError subclass if they fail.
func ValidateClaims(claims *Object, opts ValidateOptions) error {
	needed := map[string]bool{}
	for _, name := range opts.Required {
		needed[name] = true
	}
	if opts.RequireExp {
		needed["exp"] = true
	}
	sorted := make([]string, 0, len(needed))
	for name := range needed {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		if !claims.Has(name) {
			return newMissingClaimError(fmt.Sprintf("missing required claim %s", PyRepr(name)))
		}
	}

	now := opts.Now
	leeway := opts.Leeway
	exp, hasExp, err := claimNumber(claims, "exp")
	if err != nil {
		return err
	}
	nbf, hasNbf, err := claimNumber(claims, "nbf")
	if err != nil {
		return err
	}
	iat, hasIat, err := claimNumber(claims, "iat")
	if err != nil {
		return err
	}
	if hasExp && now-leeway >= exp {
		return newExpiredTokenError("token has expired")
	}
	if hasNbf && now+leeway < nbf {
		return newImmatureTokenError("token is not valid yet (nbf)")
	}
	if hasIat && now+leeway < iat {
		return newImmatureTokenError("token was issued in the future (iat)")
	}
	if opts.MaxAge != nil {
		if !hasIat {
			return newMissingClaimError("max_age check requires an 'iat' claim")
		}
		if now-leeway > iat+*opts.MaxAge {
			return newExpiredTokenError("token is older than max_age")
		}
	}

	iss, hasIss, err := expectStringClaim(claims, "iss")
	if err != nil {
		return err
	}
	if _, _, err := expectStringClaim(claims, "jti"); err != nil {
		return err
	}
	sub, hasSub, err := expectStringClaim(claims, "sub")
	if err != nil {
		return err
	}
	if opts.Issuer != nil {
		allowed, ok := nameSet(opts.Issuer)
		if !ok {
			allowed = map[string]bool{fmt.Sprint(opts.Issuer): true}
		}
		if !hasIss {
			return newMissingClaimError("missing required claim 'iss'")
		}
		if !allowed[iss] {
			return newInvalidIssuerError("unexpected issuer")
		}
	}
	if opts.Subject != nil {
		if !hasSub {
			return newMissingClaimError("missing required claim 'sub'")
		}
		if sub != *opts.Subject {
			return newInvalidSubjectError("unexpected subject")
		}
	}

	if rawAud, hasAud := claims.Get("aud"); hasAud {
		audSet := map[string]bool{}
		switch aud := rawAud.(type) {
		case string:
			audSet[aud] = true
		case []any:
			for _, item := range aud {
				s, ok := item.(string)
				if !ok {
					return newInvalidClaimError("claim 'aud' must be a string or list of strings")
				}
				audSet[s] = true
			}
		case []string:
			for _, s := range aud {
				audSet[s] = true
			}
		default:
			return newInvalidClaimError("claim 'aud' must be a string or list of strings")
		}
		if opts.Audience == nil {
			return newInvalidAudienceError("token has an audience but none was expected")
		}
		wanted, ok := nameSet(opts.Audience)
		if !ok {
			wanted = map[string]bool{fmt.Sprint(opts.Audience): true}
		}
		found := false
		for aud := range audSet {
			if wanted[aud] {
				found = true
				break
			}
		}
		if !found {
			return newInvalidAudienceError("unexpected audience")
		}
	} else if opts.Audience != nil {
		return newMissingClaimError("missing required claim 'aud'")
	}
	return nil
}
