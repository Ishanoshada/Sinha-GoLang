// Package core implements the SinhaPerm 512-bit permutation, GF(2^8)
// arithmetic, and the Sinha sponge extendable-output function.
package core

// Core constants for the Sinha permutation, sponge, and utilities.
const (
	Rounds = 12
	Rate   = 16
	TagLen = 16
	M64    = uint64(1<<64 - 1)
)

// Sponge domain-separation values used across the Sinha toolkit.
const (
	DOMKeyCheck  = 4
	DOMKDFSeed   = 5
	DOMKDFOut    = 6
	DOMDual      = 7
	DOMHash      = 8
	DOMMac       = 9
	DOMRoll      = 10
	DOMRSALabel  = 11
	DOMRSAMask   = 12
	DOMRSAMsg    = 13
	DOMRSAPSS    = 14
	DOMRSAKeyChk = 15
)
