package jwt

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

// ENCODINGS lists the two supported Sinhala-JWT wire encodings.
var ENCODINGS = []string{"sinhala", "b64"}

// bytesToLetters encodes bytes (length must be a multiple of 3) as Sinhala
// letters.
func bytesToLetters(data []byte) (string, error) {
	return encoding.ToLetters(data)
}

// lettersToBytes strictly decodes a Sinhala segment. No whitespace or other
// characters are allowed, and the rune count must be a multiple of 4.
func lettersToBytes(text string) ([]byte, error) {
	runes := []rune(text)
	if len(runes)%4 != 0 {
		return nil, newDecodeError("invalid Sinhala segment length")
	}
	out := make([]byte, 0, len(runes)/4*3)
	symbols := make([]int, 0, len(runes))
	for _, r := range runes {
		idx := encoding.SymbolIndex(r)
		if idx < 0 {
			return nil, newDecodeError("invalid Sinhala segment")
		}
		symbols = append(symbols, idx)
	}
	for i := 0; i < len(symbols); i += 4 {
		value := symbols[i]<<18 | symbols[i+1]<<12 | symbols[i+2]<<6 | symbols[i+3]
		out = append(out, byte(value>>16), byte(value>>8), byte(value))
	}
	return out, nil
}

// CheckEncoding validates a wire encoding name.
func CheckEncoding(name string) (string, error) {
	for _, e := range ENCODINGS {
		if name == e {
			return name, nil
		}
	}
	return "", fmt.Errorf("encoding must be one of ('sinhala', 'b64'), got %s", PyRepr(name))
}

func checkEncoding(name string) (string, error) { return CheckEncoding(name) }

// DetectEncoding infers the wire encoding from the first character of a token.
func DetectEncoding(token string) (string, error) {
	if token == "" {
		return "", newDecodeError("empty token")
	}
	first, _ := utf8.DecodeRuneInString(token)
	if encoding.SymbolIndex(first) >= 0 {
		return "sinhala", nil
	}
	if (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
		(first >= '0' && first <= '9') || first == '-' || first == '_' {
		return "b64", nil
	}
	return "", newDecodeError("token does not start with a Sinha or base64url character")
}

func b64e(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func isB64Chars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// SegEncode encodes one segment. exact requires len(data)%3==0 in Sinhala
// mode and omits the pad counter.
func SegEncode(data []byte, encoding string, exact bool) (string, error) {
	if encoding == "b64" {
		return b64e(data), nil
	}
	if encoding != "sinhala" {
		if _, err := checkEncoding(encoding); err != nil {
			return "", err
		}
	}
	if exact {
		if len(data)%3 != 0 {
			return "", errors.New("exact segment length must be a multiple of 3")
		}
		return bytesToLetters(data)
	}
	pad := (3 - ((1 + len(data)) % 3)) % 3
	framed := make([]byte, 1+len(data)+pad)
	framed[0] = byte(pad)
	copy(framed[1:], data)
	return bytesToLetters(framed)
}

// SegDecode strictly decodes one segment.
func SegDecode(segment string, encoding string, exact bool) ([]byte, error) {
	if encoding == "b64" {
		if !isB64Chars(segment) || len(segment)%4 == 1 {
			return nil, newDecodeError("invalid base64url segment")
		}
		raw, err := base64.RawURLEncoding.DecodeString(segment)
		if err != nil {
			return nil, newDecodeError("invalid base64url segment")
		}
		if b64e(raw) != segment {
			return nil, newDecodeError("non-canonical base64url segment")
		}
		return raw, nil
	}
	if encoding != "sinhala" {
		if _, err := checkEncoding(encoding); err != nil {
			return nil, err
		}
	}
	if segment == "" {
		return nil, newDecodeError("empty Sinhala segment")
	}
	raw, err := lettersToBytes(segment)
	if err != nil {
		return nil, err
	}
	if exact {
		return raw, nil
	}
	pad := int(raw[0])
	if pad > 2 || len(raw) < 1+pad {
		return nil, newDecodeError("invalid Sinhala segment padding")
	}
	if pad > 0 {
		for _, b := range raw[len(raw)-pad:] {
			if b != 0 {
				return nil, newDecodeError("invalid Sinhala segment padding")
			}
		}
	}
	out := make([]byte, len(raw)-1-pad)
	copy(out, raw[1:len(raw)-pad])
	return out, nil
}

// checkEncoding helper unused? keep public only.

// ---------------------------------------------------------------------------
// Strict JSON parser and serializer
// ---------------------------------------------------------------------------

type jsonParser struct {
	text string
	i    int
}

type jsonSyntaxError struct{ msg string }

func (e *jsonSyntaxError) Error() string { return e.msg }

func (p *jsonParser) fail(msg string) error {
	return &jsonSyntaxError{fmt.Sprintf("%s at position %d", msg, p.i)}
}

func (p *jsonParser) skipWS() {
	for p.i < len(p.text) {
		switch p.text[p.i] {
		case ' ', '\n', '\r', '\t':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) parseString() (string, error) {
	if p.i >= len(p.text) || p.text[p.i] != '"' {
		return "", p.fail("expected string")
	}
	p.i++
	var b strings.Builder
	for p.i < len(p.text) {
		c := p.text[p.i]
		if c == '"' {
			p.i++
			return b.String(), nil
		}
		if c < 0x20 {
			return "", p.fail("invalid control character in string")
		}
		if c != '\\' {
			r, size := utf8.DecodeRuneInString(p.text[p.i:])
			b.WriteRune(r)
			p.i += size
			continue
		}
		p.i++
		if p.i >= len(p.text) {
			return "", p.fail("unterminated escape")
		}
		esc := p.text[p.i]
		p.i++
		switch esc {
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case '/':
			b.WriteByte('/')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			if p.i+4 > len(p.text) {
				return "", p.fail("invalid unicode escape")
			}
			hex := p.text[p.i : p.i+4]
			v, err := strconv.ParseUint(hex, 16, 16)
			if err != nil {
				return "", p.fail("invalid unicode escape")
			}
			p.i += 4
			r := rune(v)
			if r >= 0xD800 && r <= 0xDBFF && p.i+6 <= len(p.text) && p.text[p.i] == '\\' && p.text[p.i+1] == 'u' {
				lowHex := p.text[p.i+2 : p.i+6]
				if low, err := strconv.ParseUint(lowHex, 16, 16); err == nil && low >= 0xDC00 && low <= 0xDFFF {
					p.i += 6
					r = 0x10000 + ((r - 0xD800) << 10) + (rune(low) - 0xDC00)
				}
			}
			if r >= 0xD800 && r <= 0xDFFF {
				// Lone surrogate: Python stores it, but it cannot be encoded to
				// UTF-8. Use the replacement character for a well-formed string.
				r = utf8.RuneError
			}
			b.WriteRune(r)
		default:
			return "", p.fail("invalid escape character")
		}
	}
	return "", p.fail("unterminated string")
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *jsonParser) parseNumber() (any, error) {
	start := p.i
	if p.i < len(p.text) && p.text[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.text) {
		return nil, p.fail("invalid number")
	}
	if p.text[p.i] == '0' {
		p.i++
	} else if p.text[p.i] >= '1' && p.text[p.i] <= '9' {
		for p.i < len(p.text) && isDigit(p.text[p.i]) {
			p.i++
		}
	} else {
		return nil, p.fail("invalid number")
	}
	isFloat := false
	if p.i < len(p.text) && p.text[p.i] == '.' {
		isFloat = true
		p.i++
		if p.i >= len(p.text) || !isDigit(p.text[p.i]) {
			return nil, p.fail("invalid number")
		}
		for p.i < len(p.text) && isDigit(p.text[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.text) && (p.text[p.i] == 'e' || p.text[p.i] == 'E') {
		isFloat = true
		p.i++
		if p.i < len(p.text) && (p.text[p.i] == '+' || p.text[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.text) || !isDigit(p.text[p.i]) {
			return nil, p.fail("invalid number")
		}
		for p.i < len(p.text) && isDigit(p.text[p.i]) {
			p.i++
		}
	}
	raw := p.text[start:p.i]
	if isFloat {
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, &jsonSyntaxError{fmt.Sprintf("non-finite JSON number %s is not allowed", raw)}
		}
		return f, nil
	}
	if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return v, nil
	}
	// Arbitrary-precision integer, as Python's json module produces.
	bigVal, ok := new(big.Int).SetString(raw, 10)
	if !ok {
		return nil, p.fail("invalid number")
	}
	return bigVal, nil
}

func (p *jsonParser) parseValue(depth int) (any, error) {
	if depth > 512 {
		return nil, p.fail("maximum recursion depth exceeded")
	}
	p.skipWS()
	if p.i >= len(p.text) {
		return nil, p.fail("unexpected end of JSON")
	}
	c := p.text[p.i]
	switch {
	case c == '"':
		return p.parseString()
	case c == '{':
		p.i++
		out := NewObject()
		p.skipWS()
		if p.i < len(p.text) && p.text[p.i] == '}' {
			p.i++
			return out, nil
		}
		seen := map[string]bool{}
		for {
			p.skipWS()
			if p.i >= len(p.text) || p.text[p.i] != '"' {
				return nil, p.fail("expected object key string")
			}
			key, err := p.parseString()
			if err != nil {
				return nil, err
			}
			if seen[key] {
				return nil, &jsonSyntaxError{fmt.Sprintf("duplicate JSON key %s", pyDoubleQuote(key))}
			}
			seen[key] = true
			p.skipWS()
			if p.i >= len(p.text) || p.text[p.i] != ':' {
				return nil, p.fail("expected ':'")
			}
			p.i++
			value, err := p.parseValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out.Set(key, value)
			p.skipWS()
			if p.i < len(p.text) && p.text[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.text) && p.text[p.i] == '}' {
				p.i++
				return out, nil
			}
			return nil, p.fail("expected ',' or '}'")
		}
	case c == '[':
		p.i++
		out := []any{}
		p.skipWS()
		if p.i < len(p.text) && p.text[p.i] == ']' {
			p.i++
			return out, nil
		}
		for {
			value, err := p.parseValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, value)
			p.skipWS()
			if p.i < len(p.text) && p.text[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.text) && p.text[p.i] == ']' {
				p.i++
				return out, nil
			}
			return nil, p.fail("expected ',' or ']'")
		}
	}
	rest := p.text[p.i:]
	for _, lit := range []struct {
		word  string
		value any
	}{
		{"true", true}, {"false", false}, {"null", nil},
	} {
		if strings.HasPrefix(rest, lit.word) {
			p.i += len(lit.word)
			return lit.value, nil
		}
	}
	for _, name := range []string{"NaN", "Infinity", "-Infinity"} {
		if strings.HasPrefix(rest, name) {
			return nil, &jsonSyntaxError{fmt.Sprintf("non-finite JSON number %s is not allowed", name)}
		}
	}
	if c == '-' || (c >= '0' && c <= '9') {
		return p.parseNumber()
	}
	return nil, p.fail("unexpected character")
}

// ParseJSON parses strict JSON (rejecting duplicate keys, NaN/Infinity, and
// invalid UTF-8) and returns values using *Object, []any, string, bool,
// int64, *big.Int, float64 and nil.
func ParseJSON(raw []byte) (any, error) {
	text, err := decodeUTF8Strict(raw)
	if err != nil {
		return nil, err
	}
	p := &jsonParser{text: text}
	value, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.i != len(p.text) {
		return nil, p.fail("extra data")
	}
	return value, nil
}

func decodeUTF8Strict(raw []byte) (string, error) {
	if !utf8.Valid(raw) {
		return "", errors.New("'utf-8' codec can't decode bytes")
	}
	return string(raw), nil
}

// jsonDumps serializes obj to compact UTF-8 JSON without escaping non-ASCII,
// preserving *Object key order and rejecting non-finite numbers.
func jsonDumps(obj any) ([]byte, error) {
	var b bytes.Buffer
	if err := serializeJSON(&b, obj, map[uintptr]bool{}); err != nil {
		return nil, newJWTError("claims are not JSON serialisable: " + err.Error())
	}
	return b.Bytes(), nil
}

func jsErrorf(format string, args ...any) error {
	return &jsonSyntaxError{fmt.Sprintf(format, args...)}
}

func quoteJSONString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(b, `\u%04x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

// pythonFloatRepr formats a float64 like Python's repr()/json.dumps.
func pythonFloatRepr(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return ""
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	// Determine the decimal exponent from the shortest scientific form.
	eform := strconv.FormatFloat(f, 'e', -1, 64)
	ePos := strings.IndexByte(eform, 'e')
	exp, _ := strconv.Atoi(eform[ePos+1:])
	if exp < -4 || exp >= 16 {
		return eform
	}
	fixed := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.ContainsRune(fixed, '.') {
		fixed += ".0"
	}
	return fixed
}

func numberToJSON(b *bytes.Buffer, v any) (bool, error) {
	switch n := v.(type) {
	case int:
		b.WriteString(strconv.Itoa(n))
		return true, nil
	case int8:
		b.WriteString(strconv.FormatInt(int64(n), 10))
		return true, nil
	case int16:
		b.WriteString(strconv.FormatInt(int64(n), 10))
		return true, nil
	case int32:
		b.WriteString(strconv.FormatInt(int64(n), 10))
		return true, nil
	case int64:
		b.WriteString(strconv.FormatInt(n, 10))
		return true, nil
	case uint:
		b.WriteString(strconv.FormatUint(uint64(n), 10))
		return true, nil
	case uint8:
		b.WriteString(strconv.FormatUint(uint64(n), 10))
		return true, nil
	case uint16:
		b.WriteString(strconv.FormatUint(uint64(n), 10))
		return true, nil
	case uint32:
		b.WriteString(strconv.FormatUint(uint64(n), 10))
		return true, nil
	case uint64:
		b.WriteString(strconv.FormatUint(n, 10))
		return true, nil
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return true, jsErrorf("Out of range float values are not JSON compliant")
		}
		b.WriteString(pythonFloatRepr(f))
		return true, nil
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return true, jsErrorf("Out of range float values are not JSON compliant")
		}
		b.WriteString(pythonFloatRepr(n))
		return true, nil
	case *big.Int:
		if n == nil {
			b.WriteString("null")
		} else {
			b.WriteString(n.String())
		}
		return true, nil
	case big.Int:
		b.WriteString(n.String())
		return true, nil
	}
	return false, nil
}

func serializeJSON(b *bytes.Buffer, value any, seen map[uintptr]bool) error {
	if value == nil {
		b.WriteString("null")
		return nil
	}
	switch v := value.(type) {
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return nil
	case string:
		quoteJSONString(b, v)
		return nil
	case *Object:
		if v == nil {
			b.WriteString("null")
			return nil
		}
		b.WriteByte('{')
		for i, item := range v.Items() {
			if i > 0 {
				b.WriteByte(',')
			}
			quoteJSONString(b, item.Key)
			b.WriteByte(':')
			if err := serializeJSON(b, item.Value, seen); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	case Object:
		return serializeJSON(b, &v, seen)
	}
	if ok, err := numberToJSON(b, value); ok {
		return err
	}
	if raw, ok := value.([]byte); ok {
		_ = raw
		return errors.New("Object of type bytes is not JSON serializable")
	}

	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
			return errors.New("Object of type bytes is not JSON serializable")
		}
		ptr := rv.Pointer()
		if ptr != 0 && seen[ptr] {
			return errors.New("Circular reference detected")
		}
		if ptr != 0 {
			seen[ptr] = true
			defer delete(seen, ptr)
		}
		b.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := serializeJSON(b, rv.Index(i).Interface(), seen); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("Object of type %s is not JSON serializable", rv.Kind())
		}
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		type entry struct {
			key   string
			value reflect.Value
		}
		entries := make([]entry, 0, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			entries = append(entries, entry{iter.Key().String(), iter.Value()})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })
		b.WriteByte('{')
		for i, e := range entries {
			if i > 0 {
				b.WriteByte(',')
			}
			quoteJSONString(b, e.key)
			b.WriteByte(':')
			if err := serializeJSON(b, e.value.Interface(), seen); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	case reflect.Ptr, reflect.Interface:
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		return serializeJSON(b, rv.Elem().Interface(), seen)
	}
	return fmt.Errorf("Object of type %T is not JSON serializable", value)
}

func pyDoubleQuote(s string) string {
	var b bytes.Buffer
	quoteJSONString(&b, s)
	return b.String()
}

// JSONDumps serializes a value to compact Python-compatible JSON bytes.
func JSONDumps(obj any) ([]byte, error) { return jsonDumps(obj) }

// JSONLoadsObject parses a JSON object, rejecting duplicate keys,
// NaN/Infinity and non-UTF-8.
func JSONLoadsObject(raw []byte, what string) (*Object, error) {
	return jsonLoadsObject(raw, what)
}

func jsonLoadsObject(raw []byte, what string) (*Object, error) {
	text, err := decodeUTF8Strict(raw)
	if err != nil {
		return nil, newDecodeError(fmt.Sprintf("%s is not valid JSON: %s", what, err.Error()))
	}
	p := &jsonParser{text: text}
	value, err := p.parseValue(0)
	if err != nil {
		return nil, newDecodeError(fmt.Sprintf("%s is not valid JSON: %s", what, err.Error()))
	}
	p.skipWS()
	if p.i != len(p.text) {
		return nil, newDecodeError(fmt.Sprintf("%s is not valid JSON: %s", what, p.fail("extra data").Error()))
	}
	obj, ok := value.(*Object)
	if !ok {
		return nil, newDecodeError(what + " must be a JSON object")
	}
	return obj, nil
}
