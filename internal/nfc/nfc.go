// Package nfc implements Unicode NFC normalization using generated Unicode
// 15.1 tables (the same Unicode version shipped with the Python reference).
package nfc

const (
	sBase  = 0xAC00
	lBase  = 0x1100
	vBase  = 0x1161
	tBase  = 0x11A7
	lCount = 19
	vCount = 21
	tCount = 28
	nCount = vCount * tCount
	sCount = lCount * nCount
)

// Normalize returns s in Unicode Normalization Form C.
func Normalize(s string) string {
	if s == "" {
		return s
	}
	// Quick ASCII fast path.
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	decomposed := decompose(s)
	reorder(decomposed)
	return compose(decomposed)
}

func decompose(s string) []rune {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= sBase && r < sBase+sCount {
			index := r - sBase
			l := lBase + index/nCount
			v := vBase + (index%nCount)/tCount
			t := tBase + index%tCount
			out = append(out, l, v)
			if t != tBase {
				out = append(out, t)
			}
			continue
		}
		if d, ok := decompositions[r]; ok {
			out = append(out, d...)
		} else {
			out = append(out, r)
		}
	}
	return out
}

func reorder(rs []rune) {
	// Stable insertion sort of combining marks within each starter segment.
	for i := 1; i < len(rs); i++ {
		cc := combiningClass[rs[i]]
		if cc == 0 {
			continue
		}
		j := i
		for j > 0 {
			prev := combiningClass[rs[j-1]]
			if prev <= cc || prev == 0 {
				break
			}
			rs[j], rs[j-1] = rs[j-1], rs[j]
			j--
		}
	}
}

func compose(rs []rune) string {
	if len(rs) == 0 {
		return ""
	}
	out := make([]rune, 0, len(rs))
	starterPos := -1
	var starter rune
	lastCC := uint8(0)
	for _, r := range rs {
		cc := combiningClass[r]
		if starterPos >= 0 && (lastCC < cc || lastCC == 0) {
			if composite, ok := composePair(starter, r); ok {
				out[starterPos] = composite
				starter = composite
				continue
			}
		}
		if cc == 0 {
			starterPos = len(out)
			starter = r
		}
		lastCC = cc
		out = append(out, r)
	}
	return string(out)
}

func composePair(a, b rune) (rune, bool) {
	if composite, ok := hangulCompose(a, b); ok {
		return composite, true
	}
	if composite, ok := compositions[[2]rune{a, b}]; ok {
		return composite, true
	}
	return 0, false
}

func hangulCompose(a, b rune) (rune, bool) {
	if a >= lBase && a < lBase+lCount && b >= vBase && b < vBase+vCount {
		return sBase + ((a-lBase)*vCount+(b-vBase))*tCount, true
	}
	if a >= sBase && a < sBase+sCount && (a-sBase)%tCount == 0 && b > tBase && b < tBase+tCount {
		return a + (b - tBase), true
	}
	return 0, false
}
