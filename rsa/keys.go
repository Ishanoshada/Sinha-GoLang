package rsa

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

// PublicKey is an RSA public key (n, e).
type PublicKey struct {
	N    *big.Int
	E    int
	Size int
}

// NewPublicKey constructs a PublicKey with modulus n and exponent e.
func NewPublicKey(n *big.Int, e int) *PublicKey {
	nc := new(big.Int).Set(n)
	return &PublicKey{N: nc, E: e, Size: (nc.BitLen() + 7) / 8}
}

// NewPublicKeyDefault constructs a PublicKey with exponent 65537.
func NewPublicKeyDefault(n *big.Int) *PublicKey {
	return NewPublicKey(n, E)
}

// Bits returns the modulus bit length.
func (k *PublicKey) Bits() int { return k.N.BitLen() }

func (k *PublicKey) String() string {
	return fmt.Sprintf("<SinhaRSA PublicKey %d bits>", k.Bits())
}

// PrivateKey is an RSA private key with CRT parameters. Raw operations are
// blinded and fault-checked.
type PrivateKey struct {
	P, Q      *big.Int
	D, DP, DQ *big.Int
	QInv      *big.Int
	Public    *PublicKey
}

// NewPrivateKey constructs a PrivateKey from primes p and q and public
// exponent e.
func NewPrivateKey(p, q *big.Int, e int) (*PrivateKey, error) {
	pc := new(big.Int).Set(p)
	qc := new(big.Int).Set(q)
	if pc.Cmp(qc) < 0 {
		pc, qc = qc, pc
	}
	pMinus1 := new(big.Int).Sub(pc, big.NewInt(1))
	qMinus1 := new(big.Int).Sub(qc, big.NewInt(1))
	g := GCD(pMinus1, qMinus1)
	lam := new(big.Int).Mul(pMinus1, qMinus1)
	lam.Div(lam, g)
	be := big.NewInt(int64(e))
	d := new(big.Int).ModInverse(be, lam)
	if d == nil {
		return nil, errors.New("e is not invertible modulo lambda(n)")
	}
	dp := new(big.Int).Mod(d, pMinus1)
	dq := new(big.Int).Mod(d, qMinus1)
	qinv := new(big.Int).ModInverse(qc, pc)
	if qinv == nil {
		return nil, errors.New("q is not invertible modulo p")
	}
	n := new(big.Int).Mul(pc, qc)
	return &PrivateKey{
		P: pc, Q: qc, D: d, DP: dp, DQ: dq, QInv: qinv,
		Public: NewPublicKey(n, e),
	}, nil
}

func (k *PrivateKey) String() string {
	return fmt.Sprintf("<SinhaRSA PrivateKey %d bits (secret hidden)>", k.Public.Bits())
}

// Raw computes c^d mod n via CRT, with base blinding and a Bellcore fault
// check.
func (k *PrivateKey) Raw(c *big.Int) (*big.Int, error) {
	n := k.Public.N
	e := big.NewInt(int64(k.Public.E))
	var r *big.Int
	for {
		rnd, err := cryptorand.Int(cryptorand.Reader, n)
		if err != nil {
			return nil, err
		}
		if rnd.Cmp(big.NewInt(1)) > 0 && GCD(rnd, n).Cmp(big.NewInt(1)) == 0 {
			r = rnd
			break
		}
	}
	re := new(big.Int).Exp(r, e, n)
	blinded := new(big.Int).Mul(c, re)
	blinded.Mod(blinded, n)

	m1 := new(big.Int).Mod(blinded, k.P)
	m1.Exp(m1, k.DP, k.P)
	m2 := new(big.Int).Mod(blinded, k.Q)
	m2.Exp(m2, k.DQ, k.Q)
	diff := new(big.Int).Sub(m1, m2)
	diff.Mod(diff, k.P)
	h := new(big.Int).Mul(k.QInv, diff)
	h.Mod(h, k.P)
	m := new(big.Int).Mul(h, k.Q)
	m.Add(m, m2)
	m.Mod(m, n)

	check := new(big.Int).Exp(m, e, n)
	if check.Cmp(blinded) != 0 {
		return nil, newRSAError("internal fault")
	}
	rInv := new(big.Int).ModInverse(r, n)
	if rInv == nil {
		return nil, newRSAError("internal fault")
	}
	result := new(big.Int).Mul(m, rInv)
	result.Mod(result, n)
	return result, nil
}

// GenerateKeypair returns (PublicKey, PrivateKey). bits must be a multiple of
// 16.
func GenerateKeypair(bits int, unsafeSmall bool) (*PublicKey, *PrivateKey, error) {
	if bits%16 != 0 {
		return nil, nil, errors.New("bits must be a multiple of 16")
	}
	if bits < HardMinBits || (bits < MinBits && !unsafeSmall) {
		return nil, nil, fmt.Errorf(
			"bits must be >= %d (unsafe_small=True allows >= %d, tests only)",
			MinBits, HardMinBits,
		)
	}
	half := bits / 2
	for {
		p, err := GenPrime(half)
		if err != nil {
			return nil, nil, err
		}
		q, err := GenPrime(half)
		if err != nil {
			return nil, nil, err
		}
		if p.Cmp(q) == 0 {
			continue
		}
		diff := new(big.Int).Sub(p, q)
		diff.Abs(diff)
		if diff.BitLen() > half-100 {
			private, err := NewPrivateKey(p, q, E)
			if err != nil {
				return nil, nil, err
			}
			return private.Public, private, nil
		}
	}
}

// GenerateKeypairDefault generates a 2048-bit keypair (the safe default).
func GenerateKeypairDefault() (*PublicKey, *PrivateKey, error) {
	return GenerateKeypair(MinBits, false)
}

// -- key text encoding: Sinhala letters, length-prefixed, with 4-byte checksum

func i2b(value *big.Int) []byte {
	raw := value.Bytes()
	if len(raw) == 0 {
		raw = []byte{0}
	}
	out := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(out[:2], uint16(len(raw)))
	copy(out[2:], raw)
	return out
}

func packKey(tag string, ints ...*big.Int) []byte {
	body := make([]byte, 0, len(tag)+64*len(ints))
	body = append(body, tag...)
	for _, value := range ints {
		body = append(body, i2b(value)...)
	}
	raw := make([]byte, 0, 4+len(body)+4+3)
	raw = append(raw, core.U32BE(len(body))...)
	raw = append(raw, body...)
	raw = append(raw, core.XOF(body, 4, DKeyChk)...)
	for len(raw)%3 != 0 {
		raw = append(raw, 0)
	}
	return raw
}

func unpackKey(raw []byte, tag string) ([]*big.Int, error) {
	fail := errors.New("Key එක වැරදියි (format/checksum)")
	if len(raw) < 4 {
		return nil, fail
	}
	length := int(binary.BigEndian.Uint32(raw[:4]))
	if length < 0 || 4+length > len(raw) || 4+length+4 > len(raw) {
		return nil, fail
	}
	body := raw[4 : 4+length]
	check := raw[4+length : 8+length]
	if !core.AllZero(raw[8+length:]) {
		return nil, fail
	}
	if !core.ConstantTimeEqual(check, core.XOF(body, 4, DKeyChk)) {
		return nil, fail
	}
	if len(body) < len(tag) || string(body[:len(tag)]) != tag {
		return nil, fail
	}
	var ints []*big.Int
	i := len(tag)
	for i < len(body) {
		if i+2 > len(body) {
			return nil, fail
		}
		size := int(binary.BigEndian.Uint16(body[i : i+2]))
		i += 2
		if i+size > len(body) {
			return nil, fail
		}
		ints = append(ints, new(big.Int).SetBytes(body[i:i+size]))
		i += size
	}
	return ints, nil
}

// ExportPublic encodes a public key as grouped Sinhala letters. Optional
// group size defaults to 8.
func ExportPublic(public *PublicKey, group ...int) (string, error) {
	g := 8
	if len(group) > 0 {
		g = group[0]
	}
	text, err := encoding.ToLetters(packKey("SPUB1", public.N, big.NewInt(int64(public.E))))
	if err != nil {
		return "", err
	}
	return encoding.Group(text, g), nil
}

// ImportPublic parses a public key produced by ExportPublic.
func ImportPublic(text string) (*PublicKey, error) {
	raw, err := encoding.FromLetters(text)
	if err != nil {
		return nil, err
	}
	ints, err := unpackKey(raw, "SPUB1")
	if err != nil {
		return nil, err
	}
	if len(ints) != 2 {
		return nil, errors.New("Public key එක වැරදියි")
	}
	n, e := ints[0], ints[1]
	if e.Cmp(big.NewInt(E)) != 0 || n.BitLen()%16 != 0 || n.BitLen() < HardMinBits || n.Bit(0) == 0 {
		return nil, errors.New("Public key එක වැරදියි")
	}
	return NewPublicKey(n, E), nil
}

// -- private key sealing ---------------------------------------------------

// Scrypt sealing constants.
const (
	ScryptAvailable = true
	SealTag         = "SKS1"
	ScryptLogn      = 17
	ScryptMinLogn   = 15
	ScryptMaxLogn   = 22
	scryptR         = 8
)

func scryptPasswordKey(password string, salt []byte, logN int) ([]byte, error) {
	return scryptKey([]byte(password), salt, logN, scryptR, 1, 32)
}

func resolveKDF(kdfName string) (string, error) {
	if kdfName == "" || kdfName == "auto" {
		return "scrypt", nil
	}
	if kdfName != "scrypt" && kdfName != "sinha" {
		return "", errors.New("kdf must be 'auto', 'scrypt' or 'sinha'")
	}
	return kdfName, nil
}

func checkScryptLogn(logN int) error {
	if logN < ScryptMinLogn || logN > ScryptMaxLogn {
		return fmt.Errorf("scrypt logn must be %d..%d", ScryptMinLogn, ScryptMaxLogn)
	}
	return nil
}

func sealScrypt(raw []byte, password string, logN int, allowWeak bool) ([]byte, error) {
	if err := checkScryptLogn(logN); err != nil {
		return nil, err
	}
	if !allowWeak {
		bits := kdf.EstimateEntropy(password)
		if bits < cipher.MinBits {
			return nil, kdf.NewWeakPasswordError(fmt.Sprintf(
				"Password එක දුර්වලයි (≈%.0f bits < %d). generate_passphrase() භාවිතා කරන්න.",
				bits, cipher.MinBits,
			))
		}
	}
	head := append([]byte(SealTag), byte(logN))
	salt, err := core.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	nonce, err := core.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	data := append([]byte(nil), raw...)
	for (len(head)+32+len(data)+core.TagLen)%3 != 0 {
		data = append(data, 0)
	}
	key, err := scryptPasswordKey(password, salt, logN)
	if err != nil {
		return nil, err
	}
	ad := make([]byte, 0, len(head)+32)
	ad = append(ad, head...)
	ad = append(ad, salt...)
	ad = append(ad, nonce...)
	ciphertext, tag := cipher.Wrap(key, nonce, ad, data, false)
	out := make([]byte, 0, len(ad)+len(ciphertext)+len(tag))
	out = append(out, ad...)
	out = append(out, ciphertext...)
	out = append(out, tag...)
	return out, nil
}

func unsealScrypt(blob []byte, password string) ([]byte, error) {
	if len(blob) < 5+32+core.TagLen+3 {
		return nil, errors.New("Private key එක වැරදියි")
	}
	head := blob[:5]
	salt := blob[5:21]
	nonce := blob[21:37]
	ciphertext := blob[37 : len(blob)-core.TagLen]
	tag := blob[len(blob)-core.TagLen:]
	logN := int(head[4])
	if err := checkScryptLogn(logN); err != nil {
		return nil, err
	}
	key, err := scryptPasswordKey(password, salt, logN)
	if err != nil {
		return nil, err
	}
	ad := make([]byte, 0, 37)
	ad = append(ad, head...)
	ad = append(ad, salt...)
	ad = append(ad, nonce...)
	plain, expected := cipher.Wrap(key, nonce, ad, ciphertext, true)
	if !core.ConstantTimeEqual(tag, expected) {
		return nil, errors.New("Decryption fail - password වැරදියි හෝ key file වෙනස් කර ඇත")
	}
	return plain, nil
}

// ExportPrivateConfig configures ExportPrivate.
type ExportPrivateConfig struct {
	Group         int
	KDF           string
	ScryptLogn    int
	Logn          int
	Passes        int
	AllowWeak     bool
	UnsafeLowCost bool
}

// DefaultExportPrivateConfig returns the reference defaults.
func DefaultExportPrivateConfig() ExportPrivateConfig {
	return ExportPrivateConfig{
		Group: 8, KDF: "auto", ScryptLogn: ScryptLogn,
		Logn: kdf.MinLogn, Passes: 1,
	}
}

// ExportPrivate encodes a private key; with password it is sealed. If cfg is
// omitted, DefaultExportPrivateConfig() is used.
func ExportPrivate(private *PrivateKey, password *string, cfg ...ExportPrivateConfig) (string, error) {
	var c ExportPrivateConfig
	if len(cfg) > 0 {
		c = cfg[0]
		if c.KDF == "" {
			c.KDF = "auto"
		}
		if c.ScryptLogn == 0 {
			c.ScryptLogn = ScryptLogn
		}
		if c.Logn == 0 {
			c.Logn = kdf.MinLogn
		}
		if c.Passes == 0 {
			c.Passes = 1
		}
	} else {
		c = DefaultExportPrivateConfig()
	}
	raw := packKey("SPRV1", private.P, private.Q)
	if password == nil {
		text, err := encoding.ToLetters(raw)
		if err != nil {
			return "", err
		}
		return encoding.Group(text, c.Group), nil
	}
	resolved, err := resolveKDF(c.KDF)
	if err != nil {
		return "", err
	}
	if resolved == "scrypt" {
		sealed, err := sealScrypt(raw, *password, c.ScryptLogn, c.AllowWeak)
		if err != nil {
			return "", err
		}
		text, err := encoding.ToLetters(sealed)
		if err != nil {
			return "", err
		}
		return encoding.Group(text, c.Group), nil
	}
	return cipher.Encrypt(raw, cipher.Config{
		Password: password, Logn: c.Logn, Passes: c.Passes, Group: c.Group,
		AllowWeak: c.AllowWeak, UnsafeLowCost: c.UnsafeLowCost,
	})
}

// ImportPrivateConfig configures ImportPrivate.
type ImportPrivateConfig struct {
	KDF           string
	Logn          int
	Passes        int
	UnsafeLowCost bool
}

// DefaultImportPrivateConfig returns the reference defaults.
func DefaultImportPrivateConfig() ImportPrivateConfig {
	return ImportPrivateConfig{KDF: "auto", Logn: kdf.MinLogn, Passes: 1}
}

// ImportPrivate parses a private key produced by ExportPrivate. If cfg is
// omitted, DefaultImportPrivateConfig() is used.
func ImportPrivate(text string, password *string, cfg ...ImportPrivateConfig) (*PrivateKey, error) {
	var c ImportPrivateConfig
	if len(cfg) > 0 {
		c = cfg[0]
		if c.KDF == "" {
			c.KDF = "auto"
		}
		if c.Logn == 0 {
			c.Logn = kdf.MinLogn
		}
		if c.Passes == 0 {
			c.Passes = 1
		}
	} else {
		c = DefaultImportPrivateConfig()
	}
	if c.KDF != "auto" && c.KDF != "scrypt" && c.KDF != "sinha" {
		return nil, errors.New("kdf must be 'auto', 'scrypt' or 'sinha'")
	}
	blob, err := encoding.FromLetters(text)
	if err != nil {
		return nil, err
	}
	sealed := len(blob) >= 4 && string(blob[:4]) == SealTag
	var raw []byte
	if password == nil {
		if sealed {
			return nil, errors.New("Private key එක password-protected (password දෙන්න)")
		}
		raw = blob
	} else if c.KDF == "scrypt" || (c.KDF == "auto" && sealed) {
		raw, err = unsealScrypt(blob, *password)
		if err != nil {
			return nil, err
		}
	} else {
		if c.KDF == "auto" {
			if _, err := unpackKey(blob, "SPRV1"); err != nil {
				return nil, errors.New(
					"scrypt-sealed key එකක් නොවේ (header වැරදියි / file වෙනස් වී ඇත). " +
						"Sinha ROMix වලින් seal කළ key එකක් නම් kdf='sinha' (--kdf sinha) සහ " +
						"එම logn/passes දෙන්න.",
				)
			}
			return nil, errors.New("Key file එක password-protected නොවේ (-p ඉවත් කරන්න)")
		}
		raw, err = cipher.Decrypt(text, cipher.Config{
			Password: password, Logn: c.Logn, Passes: c.Passes,
			UnsafeLowCost: c.UnsafeLowCost,
		})
		if err != nil {
			return nil, err
		}
	}
	ints, err := unpackKey(raw, "SPRV1")
	if err != nil {
		return nil, err
	}
	if len(ints) != 2 {
		return nil, errors.New("Private key එක වැරදියි")
	}
	p, q := ints[0], ints[1]
	pq := new(big.Int).Mul(p, q)
	bits := pq.BitLen()
	pMinus1 := new(big.Int).Sub(p, big.NewInt(1))
	qMinus1 := new(big.Int).Sub(q, big.NewInt(1))
	be := big.NewInt(E)
	if p.Cmp(q) == 0 || bits%16 != 0 || bits < HardMinBits ||
		GCD(pMinus1, be).Cmp(big.NewInt(1)) != 0 || GCD(qMinus1, be).Cmp(big.NewInt(1)) != 0 ||
		!(IsPrime(p, 8) && IsPrime(q, 8)) {
		return nil, errors.New("Private key එක වැරදියි")
	}
	return NewPrivateKey(p, q, E)
}

// KeyFingerprint returns a short Sinhala fingerprint of a public key. Optional
// arguments are letters (default 16) and group (default 4).
func KeyFingerprint(public *PublicKey, args ...int) (string, error) {
	letters, group := 16, 4
	if len(args) > 0 {
		letters = args[0]
	}
	if len(args) > 1 {
		group = args[1]
	}
	return hashing.Hash(packKey("SPUB1", public.N, big.NewInt(int64(public.E))), letters, group, true)
}
