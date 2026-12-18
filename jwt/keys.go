package jwt

import (
	"crypto/subtle"
	"fmt"
	"sync"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

// JWT-specific sponge domains.
const (
	DOMJWTMAC    = 16
	DOMJWTENC    = 17
	DOMJWTExpand = 18
	DOMJWTKID    = 19
	DOMJWTDERIVE = 20
	MinRawKey    = 32
)

// SinhaKey is one 256-bit master secret plus an optional public key id.
type SinhaKey struct {
	master []byte
	kid    *string

	mu     sync.Mutex
	mac    []byte
	enc    []byte
	prefix map[string]*hashing.SinhaHash
}

func distinctBytes(b []byte) int {
	var seen [256]bool
	count := 0
	for _, x := range b {
		if !seen[x] {
			seen[x] = true
			count++
		}
	}
	return count
}

func validKid(kid *string) bool {
	if kid == nil {
		return true
	}
	if *kid == "" || utf8.RuneCountInString(*kid) > 64 {
		return false
	}
	for _, r := range *kid {
		if r == '.' {
			return false
		}
	}
	return true
}

// NewSinhaKey constructs a key from an exactly 32-byte master secret.
func NewSinhaKey(master []byte, kid *string) (*SinhaKey, error) {
	if len(master) != 32 {
		return nil, newInvalidKeyError("master secret must be exactly 32 bytes")
	}
	if !validKid(kid) {
		return nil, newInvalidKeyError("kid must be a non-empty string without '.', max 64 chars")
	}
	if distinctBytes(master) < 8 {
		return nil, newInvalidKeyError("key material has far too little entropy")
	}
	m := make([]byte, 32)
	copy(m, master)
	var kidCopy *string
	if kid != nil {
		s := *kid
		kidCopy = &s
	}
	return &SinhaKey{master: m, kid: kidCopy, prefix: map[string]*hashing.SinhaHash{}}, nil
}

// GenerateSinhaKey creates a fresh random 256-bit key.
func GenerateSinhaKey(kid *string) (*SinhaKey, error) {
	master, err := core.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	return NewSinhaKey(master, kid)
}

// GenerateKey is an alias for GenerateSinhaKey.
func GenerateKey(kid *string) (*SinhaKey, error) { return GenerateSinhaKey(kid) }

// FromSinhaKeyText parses a 44-letter Sinhala key produced by
// encoding.GenerateKey.
func FromSinhaKeyText(text string, kid *string) (*SinhaKey, error) {
	master, err := encoding.ParseKey(text)
	if err != nil {
		return nil, newInvalidKeyError(err.Error())
	}
	return NewSinhaKey(master, kid)
}

// FromBytes uses at least 32 bytes of high-entropy material, expanded to 32
// bytes with the Sinha sponge when longer.
func FromBytes(raw []byte, kid *string) (*SinhaKey, error) {
	if len(raw) < MinRawKey {
		return nil, newInvalidKeyError(fmt.Sprintf("raw key material must be at least %d bytes", MinRawKey))
	}
	if distinctBytes(raw) < 8 {
		return nil, newInvalidKeyError("key material has far too little entropy")
	}
	if len(raw) == 32 {
		return NewSinhaKey(raw, kid)
	}
	return NewSinhaKey(core.XOF(raw, 32, DOMJWTExpand), kid)
}

// PasswordKeyOptions configures FromPassword.
type PasswordKeyOptions struct {
	Logn          int
	Passes        int
	Kid           *string
	UnsafeLowCost bool
}

// FromPassword derives a key from a password with Sinha's memory-hard ROMix
// KDF.
func FromPassword(password string, salt []byte, opts ...PasswordKeyOptions) (*SinhaKey, error) {
	var o PasswordKeyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.Logn == 0 {
		o.Logn = kdf.MinLogn
	}
	if o.Passes == 0 {
		o.Passes = 1
	}
	if len(salt) < 16 {
		return nil, newInvalidKeyError("salt must be at least 16 bytes")
	}
	minimum := kdf.MinLogn
	if o.UnsafeLowCost {
		minimum = 8
	}
	if o.Logn < minimum {
		return nil, newInvalidKeyError(fmt.Sprintf(
			"KDF cost logn=%d is below the safe minimum %d (unsafe_low_cost=True is for tests only)",
			o.Logn, kdf.MinLogn,
		))
	}
	derived, err := kdf.DeriveKey([]byte(password), salt, o.Logn, o.Passes)
	if err != nil {
		return nil, newInvalidKeyError(err.Error())
	}
	return NewSinhaKey(derived, o.Kid)
}

// Derive returns an application-bound sub-key. context may be a string or
// []byte and must not be empty.
func (k *SinhaKey) Derive(context any, kid *string) (*SinhaKey, error) {
	var ctx []byte
	switch v := context.(type) {
	case string:
		ctx = []byte(v)
	case []byte:
		ctx = v
	default:
		return nil, newInvalidKeyError(fmt.Sprintf("unsupported context type %T", context))
	}
	if len(ctx) == 0 {
		return nil, newInvalidKeyError("context must not be empty")
	}
	input := append(core.U32BE(len(ctx)), ctx...)
	input = append(input, k.master...)
	return NewSinhaKey(core.XOF(input, 32, DOMJWTDERIVE), kid)
}

// Master returns a copy of the raw master secret.
func (k *SinhaKey) Master() []byte {
	out := make([]byte, 32)
	copy(out, k.master)
	return out
}

// Kid returns the key id (nil when unset).
func (k *SinhaKey) Kid() *string {
	if k.kid == nil {
		return nil
	}
	s := *k.kid
	return &s
}

// MacKey returns the derived 32-byte MAC sub-key.
func (k *SinhaKey) MacKey() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.mac == nil {
		k.mac = core.XOF(k.master, 32, DOMJWTMAC)
	}
	out := make([]byte, 32)
	copy(out, k.mac)
	return out
}

// EncKey returns the derived 32-byte encryption sub-key.
func (k *SinhaKey) EncKey() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.enc == nil {
		k.enc = core.XOF(k.master, 32, DOMJWTENC)
	}
	out := make([]byte, 32)
	copy(out, k.enc)
	return out
}

// MacPrefix returns the cached keyed-sponge state with label absorbed.
// Callers must Copy() it before updating/digesting.
func (k *SinhaKey) MacPrefix(label []byte) (*hashing.SinhaHash, error) {
	key := string(label)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.prefix == nil {
		k.prefix = map[string]*hashing.SinhaHash{}
	}
	if base, ok := k.prefix[key]; ok {
		return base, nil
	}
	if k.mac == nil {
		k.mac = core.XOF(k.master, 32, DOMJWTMAC)
	}
	base, err := hashing.NewSinhaHash(nil, core.DOMMac, false)
	if err != nil {
		return nil, err
	}
	prefix := append(core.U32BE(len(k.mac)), k.mac...)
	if _, err := base.Update(prefix); err != nil {
		return nil, err
	}
	if _, err := base.Update(label); err != nil {
		return nil, err
	}
	k.prefix[key] = base
	return base, nil
}

// Fingerprint returns a public, non-reversible 8-letter id.
func (k *SinhaKey) Fingerprint() string {
	out, _ := hashing.Hash(core.XOF(k.master, 16, DOMJWTKID), 8, 0, true)
	return out
}

// KeyID returns kid when set, otherwise the fingerprint.
func (k *SinhaKey) KeyID() string {
	if k.kid != nil {
		return *k.kid
	}
	return k.Fingerprint()
}

// ToSinhaKey exports the master secret as standard 44-letter Sinhala key
// text. Optional group size defaults to 11.
func (k *SinhaKey) ToSinhaKey(group ...int) (string, error) {
	g := 11
	if len(group) > 0 {
		g = group[0]
	}
	raw := append(append([]byte(nil), k.master...), core.XOF(k.master, 1, core.DOMKeyCheck)...)
	text, err := encoding.ToLetters(raw)
	if err != nil {
		return "", err
	}
	return encoding.Group(text, g), nil
}

// String never leaks secrets.
func (k *SinhaKey) String() string {
	kid := "None"
	if k.kid != nil {
		kid = PyRepr(*k.kid)
	}
	return fmt.Sprintf("SinhaKey(kid=%s, fingerprint=%s)", kid, PyRepr(k.Fingerprint()))
}

// Equal compares master secrets in constant time.
func (k *SinhaKey) Equal(other *SinhaKey) bool {
	if k == nil || other == nil {
		return k == other
	}
	if len(k.master) != len(other.master) {
		return false
	}
	return subtle.ConstantTimeCompare(k.master, other.master) == 1
}

// KeyRing is a set of keys addressed by kid with one primary signing key.
type KeyRing struct {
	mu      sync.RWMutex
	keys    map[string]*SinhaKey
	order   []string
	primary *string
}

func newKeyRing() *KeyRing {
	return &KeyRing{keys: map[string]*SinhaKey{}}
}

// NewKeyRing builds a ring from keys (SinhaKey, key text, or bytes).
func NewKeyRing(keys ...any) (*KeyRing, error) {
	ring := newKeyRing()
	for _, key := range keys {
		if _, err := ring.Add(key, false); err != nil {
			return nil, err
		}
	}
	return ring, nil
}

// NewKeyRingWithPrimary builds a ring with the named key as primary.
func NewKeyRingWithPrimary(primary string, keys ...any) (*KeyRing, error) {
	ring, err := NewKeyRing(keys...)
	if err != nil {
		return nil, err
	}
	if err := ring.SetPrimary(primary); err != nil {
		return nil, err
	}
	return ring, nil
}

// Add adds key to the ring and returns its key id.
func (r *KeyRing) Add(key any, primary bool) (string, error) {
	k, err := coerceKey(key)
	if err != nil {
		return "", err
	}
	kid := k.KeyID()
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.keys[kid]; ok && !existing.Equal(k) {
		return "", newInvalidKeyError(fmt.Sprintf("a different key already uses kid %s", PyRepr(kid)))
	}
	if _, exists := r.keys[kid]; !exists {
		r.order = append(r.order, kid)
	}
	r.keys[kid] = k
	if primary || r.primary == nil {
		id := kid
		r.primary = &id
	}
	return kid, nil
}

// Remove deletes kid from the ring.
func (r *KeyRing) Remove(kid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.keys[kid]; !ok {
		return &KeyNotFoundError{Kid: kid}
	}
	if r.primary != nil && kid == *r.primary && len(r.keys) > 1 {
		return newInvalidKeyError("cannot remove the primary key; set another primary first")
	}
	delete(r.keys, kid)
	for i, k := range r.order {
		if k == kid {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	if len(r.keys) == 0 {
		r.primary = nil
	}
	return nil
}

// SetPrimary makes kid the primary signing key.
func (r *KeyRing) SetPrimary(kid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.keys[kid]; !ok {
		return &KeyNotFoundError{Kid: kid}
	}
	id := kid
	r.primary = &id
	return nil
}

// Primary returns the primary key, failing on an empty ring.
func (r *KeyRing) Primary() (*SinhaKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.primary == nil {
		return nil, newInvalidKeyError("key ring is empty")
	}
	k := r.keys[*r.primary]
	if k == nil {
		return nil, newInvalidKeyError("key ring is empty")
	}
	return k, nil
}

// Get returns the key for kid, or nil.
func (r *KeyRing) Get(kid string) *SinhaKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.keys[kid]
}

// All returns the primary key first, then the rest in insertion order.
func (r *KeyRing) All() []*SinhaKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*SinhaKey, 0, len(r.order))
	if r.primary != nil {
		if k := r.keys[*r.primary]; k != nil {
			out = append(out, k)
		}
	}
	for _, kid := range r.order {
		if r.primary != nil && kid == *r.primary {
			continue
		}
		out = append(out, r.keys[kid])
	}
	return out
}

// Len returns the number of keys in the ring.
func (r *KeyRing) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.keys)
}

// Kids returns key ids in insertion order.
func (r *KeyRing) Kids() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.order...)
}

// Contains reports whether kid is present.
func (r *KeyRing) Contains(kid string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.keys[kid]
	return ok
}

// String formats the ring without secrets.
func (r *KeyRing) String() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	prim := "None"
	if r.primary != nil {
		prim = PyRepr(*r.primary)
	}
	kids := make([]string, len(r.order))
	for i, k := range r.order {
		kids[i] = PyRepr(k)
	}
	return fmt.Sprintf("KeyRing(kids=[%s], primary=%s)", joinStrings(kids, ", "), prim)
}

func joinStrings(parts []string, sep string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += sep
		}
		out += p
	}
	return out
}

// KeyResolver resolves a verification key from a parsed token header.
type KeyResolver func(header *Object) (any, error)

// SimpleKeyResolver is a resolver that cannot fail.
type SimpleKeyResolver func(header *Object) any

// CoerceKey turns a user-supplied key into one SinhaKey.
func CoerceKey(key any) (*SinhaKey, error) { return coerceKey(key) }

func coerceKey(key any) (*SinhaKey, error) {
	switch v := key.(type) {
	case *SinhaKey:
		if v == nil {
			return nil, newInvalidKeyError("unsupported key type NoneType")
		}
		return v, nil
	case *KeyRing:
		if v == nil {
			return nil, newInvalidKeyError("unsupported key type NoneType")
		}
		return v.Primary()
	case string:
		return FromSinhaKeyText(v, nil)
	case []byte:
		return FromBytes(v, nil)
	case nil:
		return nil, newInvalidKeyError("unsupported key type NoneType")
	default:
		return nil, newInvalidKeyError(fmt.Sprintf("unsupported key type %T", key))
	}
}

// ResolveKeys returns candidate verification keys for a parsed header.
func ResolveKeys(key any, header *Object) ([]*SinhaKey, error) { return resolveKeys(key, header) }

func resolveKeys(key any, header *Object) ([]*SinhaKey, error) {
	switch v := key.(type) {
	case *SinhaKey:
		if v == nil {
			return nil, newInvalidKeyError("unsupported key type NoneType")
		}
		return []*SinhaKey{v}, nil
	case *KeyRing:
		if v == nil {
			return nil, newInvalidKeyError("unsupported key type NoneType")
		}
		if kidVal, ok := header.Get("kid"); ok && kidVal != nil {
			kidStr, isStr := kidVal.(string)
			if !isStr {
				return nil, newUnknownKeyIdError("token key id is not trusted")
			}
			found := v.Get(kidStr)
			if found == nil {
				return nil, newUnknownKeyIdError("token key id is not trusted")
			}
			return []*SinhaKey{found}, nil
		}
		return v.All(), nil
	case KeyResolver:
		resolved, err := v(header)
		if err != nil {
			return nil, err
		}
		k, err := coerceKey(resolved)
		if err != nil {
			return nil, err
		}
		return []*SinhaKey{k}, nil
	case SimpleKeyResolver:
		k, err := coerceKey(v(header))
		if err != nil {
			return nil, err
		}
		return []*SinhaKey{k}, nil
	default:
		k, err := coerceKey(key)
		if err != nil {
			return nil, err
		}
		return []*SinhaKey{k}, nil
	}
}
