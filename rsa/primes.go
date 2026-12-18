package rsa

import (
	"crypto/rand"
	"math/big"
)

// Miller-Rabin primality testing and prime generation (crypto/rand based).

var smallPrimes []int

func init() {
	for p := 3; p < 2000; p += 2 {
		prime := true
		for q := 3; q*q <= p; q += 2 {
			if p%q == 0 {
				prime = false
				break
			}
		}
		if prime {
			smallPrimes = append(smallPrimes, p)
		}
	}
}

// GCD returns the greatest common divisor of a and b.
func GCD(a, b *big.Int) *big.Int {
	return new(big.Int).GCD(nil, nil, a, b)
}

func randBits(bits int) (*big.Int, error) {
	if bits <= 0 {
		return new(big.Int), nil
	}
	nbytes := (bits + 7) / 8
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	value := new(big.Int).SetBytes(buf)
	mask := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	mask.Sub(mask, big.NewInt(1))
	value.And(value, mask)
	return value, nil
}

func randomBelow(n *big.Int) (*big.Int, error) {
	// Uniform-ish integer in [0, n) with the same byte-width sampling style as
	// the Python reference.
	if n.Sign() <= 0 {
		return nil, errorf("non-positive modulus")
	}
	if n.Cmp(big.NewInt(1)) == 0 {
		return new(big.Int), nil
	}
	bitLen := n.BitLen()
	nbytes := (bitLen + 7) / 8
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	v := new(big.Int).SetBytes(buf)
	return v.Mod(v, n), nil
}

// IsPrime performs trial division by small primes followed by Miller-Rabin
// with the given number of rounds.
func IsPrime(n *big.Int, rounds int) bool {
	if n.Cmp(big.NewInt(2)) < 0 {
		return false
	}
	if new(big.Int).And(n, big.NewInt(1)).Sign() == 0 {
		return n.Cmp(big.NewInt(2)) == 0
	}
	for _, p := range smallPrimes {
		bp := big.NewInt(int64(p))
		if n.Cmp(bp) == 0 {
			return true
		}
		if new(big.Int).Mod(n, bp).Sign() == 0 {
			return false
		}
	}
	d := new(big.Int).Sub(n, big.NewInt(1))
	s := 0
	for new(big.Int).And(d, big.NewInt(1)).Sign() == 0 {
		d.Rsh(d, 1)
		s++
	}
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	nMinus3 := new(big.Int).Sub(n, big.NewInt(3))
	for r := 0; r < rounds; r++ {
		offset, err := randomBelow(nMinus3)
		if err != nil {
			return false
		}
		a := new(big.Int).Add(big.NewInt(2), offset)
		x := new(big.Int).Exp(a, d, n)
		if x.Cmp(big.NewInt(1)) == 0 || x.Cmp(nMinus1) == 0 {
			continue
		}
		witness := true
		for i := 0; i < s-1; i++ {
			x.Mul(x, x)
			x.Mod(x, n)
			if x.Cmp(nMinus1) == 0 {
				witness = false
				break
			}
		}
		if witness {
			return false
		}
	}
	return true
}

// GenPrime returns a prime with the top two bits set (so p*q has exactly
// 2*bits bits) and gcd(p-1, E) == 1.
func GenPrime(bits int) (*big.Int, error) {
	if bits < 2 {
		return nil, errorf("bits must be >= 2")
	}
	top := new(big.Int).Lsh(big.NewInt(3), uint(bits-2))
	for {
		candidate, err := randBits(bits)
		if err != nil {
			return nil, err
		}
		candidate.Or(candidate, top)
		candidate.Or(candidate, big.NewInt(1))
		pMinus1 := new(big.Int).Sub(candidate, big.NewInt(1))
		if GCD(pMinus1, big.NewInt(E)).Cmp(big.NewInt(1)) != 0 {
			continue
		}
		if IsPrime(candidate, 40) {
			return candidate, nil
		}
	}
}
