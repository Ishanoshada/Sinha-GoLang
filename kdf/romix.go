// Package kdf implements the memory-hard Sinha ROMix key derivation and
// password strength helpers.
package kdf

import (
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/Ishanoshada/Sinha-GoLang/core"
)

// ROMix cost bounds.
const (
	MinLogn   = 20
	MaxLogn   = 22
	MaxPasses = 8
)

// DeriveKey derives a 32-byte key from password and salt using ROMix.
func DeriveKey(password, salt []byte, logn, passes int) ([]byte, error) {
	if logn < 0 || logn > 255 {
		return nil, errors.New("logn must be in 0..255")
	}
	if passes < 0 || passes > 255 {
		return nil, errors.New("passes must be in 0..255")
	}
	if logn > 30 {
		return nil, errors.New("logn is too large")
	}
	n := 1 << logn
	seedInput := append(core.U32BE(len(password)), password...)
	seedInput = append(seedInput, salt...)
	seedInput = append(seedInput, byte(logn), byte(passes))
	seed := core.XOF(seedInput, 64, core.DOMKDFSeed)
	var columns [8]uint64
	for i := 0; i < 8; i++ {
		columns[i] = binary.LittleEndian.Uint64(seed[i*8:])
	}
	for pass := 0; pass < passes; pass++ {
		memory := make([][8]uint64, n)
		for i := 0; i < n; i++ {
			memory[i] = columns
			columns = core.Perm(columns)
		}
		for i := 0; i < n; i++ {
			block := memory[columns[0]&uint64(n-1)]
			var mixed [8]uint64
			for j := 0; j < 8; j++ {
				mixed[j] = columns[j] ^ block[j]
			}
			columns = core.Perm(mixed)
		}
	}
	outInput := make([]byte, 64+len(salt))
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(outInput[i*8:], columns[i])
	}
	copy(outInput[64:], salt)
	return core.XOF(outInput, 32, core.DOMKDFOut), nil
}

// Calibrate chooses a KDF cost near the requested runtime for this machine.
func Calibrate(seconds float64) (int, int) {
	state := [8]uint64{1, 2, 3, 4, 5, 6, 7, 8}
	started := time.Now()
	for i := 0; i < 1000; i++ {
		state = core.Perm(state)
	}
	elapsed := time.Since(started).Seconds()
	if elapsed <= 0 {
		elapsed = 1e-9
	}
	rate := 1000 / elapsed
	budget := int(seconds * rate)
	if budget < 2 {
		budget = 2
	}
	logn := int(math.Log2(float64(budget) / 2))
	if logn < MinLogn {
		logn = MinLogn
	}
	if logn > MaxLogn {
		logn = MaxLogn
	}
	rawPasses := int(math.RoundToEven(float64(budget) / (2 * float64(int(1)<<logn))))
	passes := rawPasses
	if passes < 1 {
		passes = 1
	}
	if passes > MaxPasses {
		passes = MaxPasses
	}
	return logn, passes
}
