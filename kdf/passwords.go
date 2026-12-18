package kdf

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

// WeakPasswordError is returned when a password is below the configured
// estimated-entropy floor.
type WeakPasswordError struct {
	Msg string
}

func (e *WeakPasswordError) Error() string { return e.Msg }

// NewWeakPasswordError constructs a WeakPasswordError.
func NewWeakPasswordError(msg string) error { return &WeakPasswordError{Msg: msg} }

var commonPasswords = []string{
	"password", "passw0rd", "qwerty", "letmein", "admin", "welcome", "login", "iloveyou",
	"monkey", "dragon", "master", "sinha", "sinhala", "ishan", "srilanka", "colombo",
	"kandy", "hello", "world", "secret", "krishto", "abc", "test", "user", "root",
	"troubador", "correct", "horse", "battery", "staple", "football", "cricket",
	"freedom", "whatever", "shadow", "sunshine", "princess",
	"1234", "0000", "1111", "2024", "2025", "2026", "love", "asdf", "zxcv",
}

const (
	leetFrom = "013457@$!"
	leetTo   = "oleastasi"
)

var keyboardRows = []string{"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"}

const (
	consonants = "bdghjklmnprstvyz"
	vowels     = "aeiou"
)

var syllables []string
var syllableBits float64

func init() {
	for _, c := range consonants {
		for _, v := range vowels {
			syllables = append(syllables, string([]rune{c, v}))
		}
	}
	syllableBits = math.Log2(float64(len(syllables)))
}

func leetTranslate(r rune) rune {
	if idx := strings.IndexRune(leetFrom, r); idx >= 0 {
		// leetFrom/leetTo are ASCII, so byte index == rune index.
		return rune(leetTo[idx])
	}
	return r
}

func kbdAdjacent(a, b rune) bool {
	for _, row := range keyboardRows {
		ia := strings.IndexRune(row, a)
		ib := strings.IndexRune(row, b)
		if ia >= 0 && ib >= 0 {
			diff := ia - ib
			if diff < 0 {
				diff = -diff
			}
			if diff == 1 {
				return true
			}
		}
	}
	return false
}

func isPySpace(r rune) bool {
	return encoding.IsSpace(r)
}

func lowerRunes(s string) []rune {
	// Python str.lower() can occasionally expand a rune (not for Sinhala or
	// Latin-1 letters); per-rune lowering matches for the practical alphabet.
	out := make([]rune, 0, len(s))
	for _, r := range s {
		lowered := []rune(strings.ToLower(string(r)))
		if len(lowered) == 1 {
			out = append(out, lowered[0])
		} else {
			out = append(out, lowered...)
		}
	}
	return out
}

func isSyllablePattern(flat []rune) bool {
	if len(flat) < 6 || len(flat)%2 != 0 {
		return false
	}
	for i, r := range flat {
		if i%2 == 0 {
			if !strings.ContainsRune(consonants, r) {
				return false
			}
		} else if !strings.ContainsRune(vowels, r) {
			return false
		}
	}
	return true
}

// EstimateEntropy estimates password entropy in bits using a conservative
// heuristic.
func EstimateEntropy(password string) float64 {
	if password == "" {
		return 0.0
	}
	loweredRunes := lowerRunes(password)
	flat := make([]rune, 0, len(loweredRunes))
	for _, r := range loweredRunes {
		if isPySpace(r) || r == '-' {
			continue
		}
		flat = append(flat, r)
	}
	if isSyllablePattern(flat) {
		seen := map[string]bool{}
		count := len(flat) / 2
		for i := 0; i < len(flat); i += 2 {
			seen[string(flat[i:i+2])] = true
		}
		distinct := len(seen)
		return float64(distinct)*syllableBits + float64(count-distinct)*0.5
	}

	pRunes := []rune(password)
	low := make([]rune, len(loweredRunes))
	for i, r := range loweredRunes {
		low[i] = leetTranslate(r)
	}
	// Ensure low aligns with password runes for the \x00 masking loop.
	if len(low) != len(pRunes) {
		low = make([]rune, len(pRunes))
		for i, r := range pRunes {
			low[i] = leetTranslate([]rune(strings.ToLower(string(r)))[0])
		}
	}
	words := append([]string(nil), commonPasswords...)
	sort.SliceStable(words, func(i, j int) bool { return len(words[i]) > len(words[j]) })
	bits := 0.0
	for _, word := range words {
		w := []rune(word)
		for {
			at := indexRunes(low, w)
			if at < 0 {
				break
			}
			for j := 0; j < len(w); j++ {
				low[at+j] = 0
			}
			bits += 7
		}
	}

	pool := 0
	hasLower, hasUpper, hasDigit, hasPunct, hasNonASCII := false, false, false, false, false
	for _, r := range pRunes {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
		if r < 128 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
				hasPunct = true
			}
		} else {
			hasNonASCII = true
		}
	}
	if hasLower {
		pool += 26
	}
	if hasUpper {
		pool += 26
	}
	if hasDigit {
		pool += 10
	}
	if hasPunct {
		pool += 33
	}
	if hasNonASCII {
		pool += 64
	}
	if pool < 2 {
		pool = 2
	}
	base := math.Log2(float64(pool))
	seen := map[rune]bool{}
	for i, char := range pRunes {
		if low[i] == 0 {
			continue
		}
		bitsPerChar := base
		var previous rune
		hasPrev := i > 0
		if hasPrev {
			prevLowered := []rune(strings.ToLower(string(pRunes[i-1])))
			if len(prevLowered) > 0 {
				previous = prevLowered[0]
				if len(prevLowered) != 1 {
					previous = prevLowered[len(prevLowered)-1]
				}
			}
		}
		charLowered := []rune(strings.ToLower(string(char)))
		lowered := charLowered[0]
		if hasPrev && len(charLowered) == 1 && lowered == previous {
			bitsPerChar = 0.3
		} else if hasPrev && (absInt(int(lowered)-int(previous)) == 1 || kbdAdjacent(lowered, previous)) {
			bitsPerChar = 1.5
		} else if seen[char] {
			bitsPerChar = base * 0.5
		}
		seen[char] = true
		bits += bitsPerChar
	}
	return bits
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func indexRunes(haystack, needle []rune) int {
	if len(needle) == 0 {
		return 0
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// formatG3 formats like Python's format(x, ".3g") / format(x, ",.3g")
// (fixed results for 3 significant digits never reach 1000, so grouping
// commas do not apply).
func formatG3(x float64) string {
	if math.IsNaN(x) {
		return "nan"
	}
	if math.IsInf(x, 1) {
		return "inf"
	}
	if math.IsInf(x, -1) {
		return "-inf"
	}
	return pythonG(x, 3)
}

func pythonG(x float64, precision int) string {
	if x == 0 {
		return "0"
	}
	return strconv.FormatFloat(x, 'g', precision, 64)
}

func formatE1(x float64) string {
	return strconv.FormatFloat(x, 'e', 1, 64)
}

// CrackTime formats expected brute-force crack time for bits at
// guessesPerSec.
func CrackTime(bits, guessesPerSec float64) string {
	shift := bits - 1
	if shift < 0 {
		shift = 0
	}
	seconds := math.Exp2(shift) / guessesPerSec
	units := []struct {
		name string
		size float64
	}{
		{"years", 31557600},
		{"days", 86400},
		{"hours", 3600},
		{"minutes", 60},
	}
	for _, u := range units {
		if seconds >= u.size {
			amount := seconds / u.size
			if amount < 1e12 {
				return formatG3(amount) + " " + u.name
			}
			return formatE1(amount) + " " + u.name
		}
	}
	return formatG3(seconds) + " seconds"
}

func randBelow(n int) (int, error) {
	limit := 256 - 256%n
	for {
		b, err := core.RandomBytes(1)
		if err != nil {
			return 0, err
		}
		if int(b[0]) < limit {
			return int(b[0]) % n, nil
		}
	}
}

// GeneratePassphrase generates a pronounceable passphrase with at least bits
// of entropy, grouping syllables into words of perWord syllables.
func GeneratePassphrase(bits int, perWord int) (string, error) {
	if perWord < 1 {
		return "", errors.New("perWord must be a positive integer")
	}
	count := int(math.Ceil(float64(bits) / syllableBits))
	if count <= 0 {
		return "", nil
	}
	chosen := make([]string, count)
	for i := 0; i < count; i++ {
		idx, err := randBelow(len(syllables))
		if err != nil {
			return "", err
		}
		chosen[i] = syllables[idx]
	}
	var words []string
	for i := 0; i < len(chosen); i += perWord {
		end := i + perWord
		if end > len(chosen) {
			end = len(chosen)
		}
		words = append(words, strings.Join(chosen[i:end], ""))
	}
	return strings.Join(words, " "), nil
}

var _ = unicode.IsSpace
