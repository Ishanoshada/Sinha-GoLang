package encoding

import "fmt"

// Single-symbol error detection and correction over GF(2^6) for Sinhala letters.
var exp6 [126]byte
var log6 [64]byte

func init() {
	x := 1
	for i := 0; i < 63; i++ {
		exp6[i] = byte(x)
		log6[x] = byte(i)
		x <<= 1
		if x&64 != 0 {
			x ^= 0x43
		}
	}
	for i := 63; i < 126; i++ {
		exp6[i] = exp6[i-63]
	}
}

func gm6(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return exp6[int(log6[a])+int(log6[b])]
}

func symbolsOf(text string) ([]byte, error) {
	symbols := make([]byte, 0, len(text))
	for _, ch := range text {
		if IsSpace(ch) {
			continue
		}
		idx := SymbolIndex(ch)
		if idx < 0 {
			return nil, fmt.Errorf("Sinha alphabet එකට අයිති නැති අකුරක්: %q", ch)
		}
		symbols = append(symbols, byte(idx))
	}
	return symbols, nil
}

func parity(symbols []byte) (byte, byte) {
	var p0, p1 byte
	for i, value := range symbols {
		p0 ^= value
		p1 ^= gm6(value, exp6[i%63])
	}
	return p0, p1
}

// CheckLetters computes the 2-letter GF(2^6) check code for a Sinhala string.
func CheckLetters(text string) (string, error) {
	symbols, err := symbolsOf(text)
	if err != nil {
		return "", err
	}
	p0, p1 := parity(symbols)
	return string([]rune{Alphabet[p0], Alphabet[p1]}), nil
}

// WithCheck appends the 2-letter GF(2^6) check code to text.
func WithCheck(text string) (string, error) {
	check, err := CheckLetters(text)
	if err != nil {
		return "", err
	}
	return text + check, nil
}

// VerifyCheck reports whether text has a valid 2-letter check suffix.
func VerifyCheck(text string) (bool, error) {
	symbols, err := symbolsOf(text)
	if err != nil {
		return false, err
	}
	if len(symbols) < 2 {
		return false, nil
	}
	p0, p1 := parity(symbols[:len(symbols)-2])
	return p0 == symbols[len(symbols)-2] && p1 == symbols[len(symbols)-1], nil
}

// CorrectCheck returns (fixedText, status) for a single-symbol correction
// attempt. Status is "ok", "uncorrectable", or "corrected@<location>".
func CorrectCheck(text string) (string, string, error) {
	symbols, err := symbolsOf(text)
	if err != nil {
		return "", "", err
	}
	if len(symbols) < 3 || len(symbols)-2 > 63 {
		return text, "uncorrectable", nil
	}
	data := symbols[:len(symbols)-2]
	check0 := symbols[len(symbols)-2]
	check1 := symbols[len(symbols)-1]
	p0, p1 := parity(data)
	syndrome0, syndrome1 := p0^check0, p1^check1
	if syndrome0 == 0 && syndrome1 == 0 {
		return text, "ok", nil
	}
	fixed := append([]byte(nil), symbols...)
	var location string
	switch {
	case syndrome1 == 0:
		fixed[len(fixed)-2] ^= syndrome0
		location = "check0"
	case syndrome0 == 0:
		fixed[len(fixed)-1] ^= syndrome1
		location = "check1"
	default:
		index := (int(log6[syndrome1]) - int(log6[syndrome0]) + 63) % 63
		if index >= len(data) {
			return text, "uncorrectable", nil
		}
		fixed[index] ^= syndrome0
		location = fmt.Sprintf("%d", index)
	}
	runes := make([]rune, len(fixed))
	for i, value := range fixed {
		runes[i] = Alphabet[value]
	}
	return string(runes), "corrected@" + location, nil
}
