package core

// Sinha sponge extendable-output function (rate 128 / capacity 384).

// XOF squeezes outlen bytes from the Sinha sponge under domain.
func XOF(data []byte, outlen int, domain byte) []byte {
	if outlen < 0 {
		panic("outlen must be non-negative")
	}
	var state [64]byte
	copy(state[48:56], "SINHA-v2")
	state[56] = domain
	state[57] = Rate
	P(state[:])

	// Domain-separated padded input: data || 0x80 || zero padding to a rate boundary.
	paddedLen := len(data) + 1
	if rem := paddedLen % Rate; rem != 0 {
		paddedLen += Rate - rem
	}
	padded := make([]byte, paddedLen)
	copy(padded, data)
	padded[len(data)] = 0x80
	for i := 0; i < len(padded); i += Rate {
		XORInto(state[:], 0, padded[i:i+Rate])
		P(state[:])
	}

	if outlen == 0 {
		return []byte{}
	}
	out := make([]byte, 0, outlen)
	for len(out) < outlen {
		out = append(out, state[:Rate]...)
		P(state[:])
	}
	return out[:outlen]
}
