// Package sinha is the root convenience facade for the Sinha v1.2.0
// experimental cryptographic toolkit (zero-dependency Go port).
//
// This package is a research prototype and has not received independent
// cryptanalysis. Use a standard, reviewed cryptographic library for real
// secrets.
//
// The implementation lives in focused subpackages (core, encoding, hashing,
// kdf, cipher, rsa, jwt). This root package re-exports the most commonly used
// API so callers can either import github.com/Ishanoshada/Sinha-GoLang or the
// individual subpackages. Go-idiomatic names are used: exported identifiers are
// capitalised, invalid user input returns an error, and JWT helpers carry a
// JWT prefix to avoid colliding with the cipher and RSA entry points.
package sinha

import (
	"math/big"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/jwt"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
	"github.com/Ishanoshada/Sinha-GoLang/rsa"
)

// Version is the Sinha toolkit version implemented by this module.
const Version = "1.2.0"

// Core constants.
const (
	Rounds = core.Rounds
	Rate   = core.Rate
	TagLen = core.TagLen
	M64    = core.M64

	DOMKeyCheck  = core.DOMKeyCheck
	DOMKDFSeed   = core.DOMKDFSeed
	DOMKDFOut    = core.DOMKDFOut
	DOMDual      = core.DOMDual
	DOMHash      = core.DOMHash
	DOMMac       = core.DOMMac
	DOMRoll      = core.DOMRoll
	DOMRSALabel  = core.DOMRSALabel
	DOMRSAMask   = core.DOMRSAMask
	DOMRSAMsg    = core.DOMRSAMsg
	DOMRSAPSS    = core.DOMRSAPSS
	DOMRSAKeyChk = core.DOMRSAKeyChk
)

// Encoding and hashing constants.
const (
	HashLetters = hashing.HashLetters
	P61         = hashing.P61

	Label      = cipher.Label
	MinBits    = cipher.MinBits
	MinPayload = cipher.MinPayload

	MinLogn   = kdf.MinLogn
	MaxLogn   = kdf.MaxLogn
	MaxPasses = kdf.MaxPasses

	ScryptAvailable = rsa.ScryptAvailable
	ScryptLogn      = rsa.ScryptLogn
	ScryptMinLogn   = rsa.ScryptMinLogn
	ScryptMaxLogn   = rsa.ScryptMaxLogn
)

// Alphabet is the 64-letter Sinhala alphabet used by Sinha encodings.
var Alphabet = encoding.Alphabet

// JWT constants and sentinels.
var (
	JWTMacAlgs            = jwt.MACAlgs
	JWTEncodings          = jwt.ENCODINGS
	ErrRevocationListFull = jwt.ErrRevocationListFull
	NoExpiry              = jwt.NoExpiry
	TypSigned             = jwt.TypSigned
	TypEncrypted          = jwt.TypEncrypted
)

// Core permutation, sponge, GF(2^8) and utility helpers.
func GFMul(a, b byte) byte                             { return core.GFMul(a, b) }
func GFInv(a byte) byte                                { return core.GFInv(a) }
func P(state []byte)                                   { core.P(state) }
func Perm(cols [8]uint64) [8]uint64                    { return core.Perm(cols) }
func PermReference(cols [8]uint64) [8]uint64           { return core.PermReference(cols) }
func PermBytes(state []byte) []byte                    { return core.PermBytes(state) }
func XOF(data []byte, outlen int, domain byte) []byte  { return core.XOF(data, outlen, domain) }
func Padme(length int) int                             { return core.Padme(length) }
func SBox() [256]byte                                  { return core.SBox() }
func MDS() [8][8]byte                                  { return core.MDS() }
func TTable(i int) [256]uint64                         { return core.TTable(i) }
func RoundConstants() [Rounds][8]uint64                { return core.RoundConstants() }
func U32BE(n int) []byte                               { return core.U32BE(n) }
func XORInto(state []byte, offset int, data []byte)    { core.XORInto(state, offset, data) }
func AllZero(b []byte) bool                            { return core.AllZero(b) }
func IsFinite(f float64) bool                          { return core.IsFinite(f) }
func ConstantTimeEqual(a, b []byte) bool               { return core.ConstantTimeEqual(a, b) }
func ConstantTimeEqualStrings(a, b string) bool        { return core.ConstantTimeEqualStrings(a, b) }
func BytesOf(data any, normalize bool) ([]byte, error) { return core.BytesOf(data, normalize) }
func MustBytesOf(data any, normalize bool) []byte      { return core.MustBytesOf(data, normalize) }
func DecodeUTF8Strict(data []byte) (string, error)     { return core.DecodeUTF8Strict(data) }
func RandomBytes(n int) ([]byte, error)                { return core.RandomBytes(n) }
func MustRandomBytes(n int) []byte                     { return core.MustRandomBytes(n) }

// Sinhala encoding, key formatting and check-letter helpers.
func ToLetters(data []byte) (string, error)            { return encoding.ToLetters(data) }
func FromLetters(text string) ([]byte, error)          { return encoding.FromLetters(text) }
func Group(text string, size int) string               { return encoding.Group(text, size) }
func GenerateKey(group int) (string, error)            { return encoding.GenerateKey(group) }
func SymbolIndex(ch rune) int                          { return encoding.SymbolIndex(ch) }
func IsSpace(ch rune) bool                             { return encoding.IsSpace(ch) }
func ParseKey(text string) ([]byte, error)             { return encoding.ParseKey(text) }
func CheckLetters(text string) (string, error)         { return encoding.CheckLetters(text) }
func WithCheck(text string) (string, error)            { return encoding.WithCheck(text) }
func VerifyCheck(text string) (bool, error)            { return encoding.VerifyCheck(text) }
func CorrectCheck(text string) (string, string, error) { return encoding.CorrectCheck(text) }

// Hashing, MAC, fingerprint and rolling hash helpers.
func Hash(data any, letters int, group int, normalize bool) (string, error) {
	return hashing.Hash(data, letters, group, normalize)
}
func Fingerprint(data any, letters int) (string, error)  { return hashing.Fingerprint(data, letters) }
func MAC(key any, data any, letters int) (string, error) { return hashing.MAC(key, data, letters) }
func MACVerify(key any, data any, tag string, letters int) (bool, error) {
	return hashing.MACVerify(key, data, tag, letters)
}
func BytesToLetters(raw []byte, count int) (string, error) {
	return hashing.BytesToLetters(raw, count)
}
func BucketOf(value uint64, count int) int { return hashing.BucketOf(value, count) }
func NewSinhaHash(data any, domain int, normalize bool) (*SinhaHash, error) {
	return hashing.NewSinhaHash(data, domain, normalize)
}
func NewSinhaRoll(seed any, normalize bool) (*SinhaRoll, error) {
	return hashing.NewSinhaRoll(seed, normalize)
}

// Type aliases for hashing types.
type SinhaHash = hashing.SinhaHash
type SinhaRoll = hashing.SinhaRoll

// KDF and password helpers.
func DeriveKey(password, salt []byte, logn, passes int) ([]byte, error) {
	return kdf.DeriveKey(password, salt, logn, passes)
}
func Calibrate(seconds float64) (int, int)         { return kdf.Calibrate(seconds) }
func EstimateEntropy(password string) float64      { return kdf.EstimateEntropy(password) }
func CrackTime(bits, guessesPerSec float64) string { return kdf.CrackTime(bits, guessesPerSec) }
func GeneratePassphrase(bits, perWord int) (string, error) {
	return kdf.GeneratePassphrase(bits, perWord)
}

// WeakPasswordError is returned when a password is below the configured floor.
type WeakPasswordError = kdf.WeakPasswordError

// Authenticated encryption API.
func Encrypt(plaintext any, cfg Config) (string, error) { return cipher.Encrypt(plaintext, cfg) }
func Decrypt(text string, cfg Config) ([]byte, error)   { return cipher.Decrypt(text, cfg) }
func DecryptString(text string, cfg Config) (string, error) {
	return cipher.DecryptString(text, cfg)
}
func DefaultConfig() Config { return cipher.DefaultConfig() }
func CheckCost(password *string, logn, passes int, unsafeLowCost bool) error {
	return cipher.CheckCost(password, logn, passes, unsafeLowCost)
}
func Secret(password, key *string, salt []byte, logn, passes int, enforce, allowWeak bool) ([]byte, error) {
	return cipher.Secret(password, key, salt, logn, passes, enforce, allowWeak)
}
func Wrap(key, nonce, ad, data []byte, decrypt bool) ([]byte, []byte) {
	return cipher.Wrap(key, nonce, ad, data, decrypt)
}
func PayloadLen(plaintextLength int) int { return cipher.PayloadLen(plaintextLength) }
func NewSinhaCipher(password *string, cfg *Config) *SinhaCipher {
	return cipher.NewSinhaCipher(password, cfg)
}

// Type aliases for cipher types.
type Config = cipher.Config
type SinhaCipher = cipher.SinhaCipher

// RSA public-key cryptography API.
func GenerateKeypair(bits int, unsafeSmall bool) (*PublicKey, *PrivateKey, error) {
	return rsa.GenerateKeypair(bits, unsafeSmall)
}
func GenerateKeypairDefault() (*PublicKey, *PrivateKey, error) {
	return rsa.GenerateKeypairDefault()
}
func ExportPublic(public *PublicKey, group ...int) (string, error) {
	return rsa.ExportPublic(public, group...)
}
func ImportPublic(text string) (*PublicKey, error) { return rsa.ImportPublic(text) }
func ExportPrivate(private *PrivateKey, password *string, cfg ...ExportPrivateConfig) (string, error) {
	return rsa.ExportPrivate(private, password, cfg...)
}
func ImportPrivate(text string, password *string, cfg ...ImportPrivateConfig) (*PrivateKey, error) {
	return rsa.ImportPrivate(text, password, cfg...)
}
func KeyFingerprint(public *PublicKey, args ...int) (string, error) {
	return rsa.KeyFingerprint(public, args...)
}
func EncryptPK(plaintext any, public *PublicKey, group ...int) (string, error) {
	return rsa.EncryptPK(plaintext, public, group...)
}
func DecryptPK(text string, private *PrivateKey) ([]byte, error) {
	return rsa.DecryptPK(text, private)
}
func DecryptPKString(text string, private *PrivateKey) (string, error) {
	return rsa.DecryptPKString(text, private)
}
func Sign(message any, private *PrivateKey, group ...int) (string, error) {
	return rsa.Sign(message, private, group...)
}
func Verify(message any, signature string, public *PublicKey) bool {
	return rsa.Verify(message, signature, public)
}
func DefaultExportPrivateConfig() ExportPrivateConfig {
	return rsa.DefaultExportPrivateConfig()
}
func DefaultImportPrivateConfig() ImportPrivateConfig {
	return rsa.DefaultImportPrivateConfig()
}
func GenPrime(bits int) (*big.Int, error)       { return rsa.GenPrime(bits) }
func IsPrime(n *big.Int, rounds int) bool       { return rsa.IsPrime(n, rounds) }
func GCD(a, b *big.Int) *big.Int                { return rsa.GCD(a, b) }
func NewPublicKey(n *big.Int, e int) *PublicKey { return rsa.NewPublicKey(n, e) }
func NewPublicKeyDefault(n *big.Int) *PublicKey { return rsa.NewPublicKeyDefault(n) }
func NewPrivateKey(p, q *big.Int, e int) (*PrivateKey, error) {
	return rsa.NewPrivateKey(p, q, e)
}

// Type aliases for RSA types.
type (
	PublicKey           = rsa.PublicKey
	PrivateKey          = rsa.PrivateKey
	SinhaRSAError       = rsa.SinhaRSAError
	ExportPrivateConfig = rsa.ExportPrivateConfig
	ImportPrivateConfig = rsa.ImportPrivateConfig
)

// Sinhala-JWT API.
func JWTEncode(claims any, key any, opts ...EncodeOptions) (string, error) {
	return jwt.Encode(claims, key, opts...)
}
func JWTSign(payload any, key any, opts ...SignOptions) (string, error) {
	return jwt.Sign(payload, key, opts...)
}
func JWTEncrypt(payload any, key any, opts ...EncryptOptions) (string, error) {
	return jwt.Encrypt(payload, key, opts...)
}
func JWTDecode(token string, key any, opts ...DecodeOptions) (*Object, error) {
	return jwt.Decode(token, key, opts...)
}
func JWTDecodeComplete(token string, key any, opts ...DecodeOptions) (*Token, error) {
	return jwt.DecodeComplete(token, key, opts...)
}
func JWTDecrypt(token string, key any, opts ...DecryptOptions) (*Object, []byte, error) {
	return jwt.Decrypt(token, key, opts...)
}
func JWTVerifySignature(token string, key any, opts ...VerifySignatureOptions) (*Object, []byte, error) {
	return jwt.VerifySignature(token, key, opts...)
}
func JWTInspectUnverified(token string) (*Object, error) {
	return jwt.InspectUnverified(token)
}
func JWTRecode(token string, encodingName string) (string, error) {
	return jwt.Recode(token, encodingName)
}
func JWTTokenType(token string) (string, error) { return jwt.TokenType(token) }
func JWTDetectEncoding(token string) (string, error) {
	return jwt.DetectEncoding(token)
}
func JWTCheckEncoding(name string) (string, error) { return jwt.CheckEncoding(name) }
func JWTBuildClaims(claims any, opts ...*BuildClaimsOptions) (*Object, error) {
	return jwt.BuildClaims(claims, opts...)
}
func JWTValidateClaims(claims *Object, opts ValidateOptions) error {
	return jwt.ValidateClaims(claims, opts)
}
func JWTParseDuration(value any) (float64, error) { return jwt.ParseDuration(value) }
func JWTExtractBearer(headerValue *string) (string, error) {
	return jwt.ExtractBearer(headerValue)
}
func JWTNewObject() *Object                     { return jwt.NewObject() }
func JWTObjectOf(keyValues ...any) *Object      { return jwt.ObjectOf(keyValues...) }
func JWTObjectFromMap(m map[string]any) *Object { return jwt.ObjectFromMap(m) }
func JWTParseJSON(raw []byte) (any, error)      { return jwt.ParseJSON(raw) }
func JWTJSONDumps(obj any) ([]byte, error)      { return jwt.JSONDumps(obj) }

func JWTGenerateKey(kid *string) (*SinhaKey, error)      { return jwt.GenerateKey(kid) }
func JWTGenerateSinhaKey(kid *string) (*SinhaKey, error) { return jwt.GenerateSinhaKey(kid) }
func JWTNewSinhaKey(master []byte, kid *string) (*SinhaKey, error) {
	return jwt.NewSinhaKey(master, kid)
}
func JWTFromBytes(raw []byte, kid *string) (*SinhaKey, error) {
	return jwt.FromBytes(raw, kid)
}
func JWTFromSinhaKeyText(text string, kid *string) (*SinhaKey, error) {
	return jwt.FromSinhaKeyText(text, kid)
}
func JWTFromPassword(password string, salt []byte, opts ...PasswordKeyOptions) (*SinhaKey, error) {
	return jwt.FromPassword(password, salt, opts...)
}
func JWTCoerceKey(key any) (*SinhaKey, error) { return jwt.CoerceKey(key) }
func JWTResolveKeys(key any, header *Object) ([]*SinhaKey, error) {
	return jwt.ResolveKeys(key, header)
}
func JWTNewSinhaJWT(key any, opts ...*JWTOptions) (*SinhaJWT, error) {
	return jwt.NewSinhaJWT(key, opts...)
}
func JWTNewKeyRing(keys ...any) (*KeyRing, error) { return jwt.NewKeyRing(keys...) }
func JWTNewKeyRingWithPrimary(primary string, keys ...any) (*KeyRing, error) {
	return jwt.NewKeyRingWithPrimary(primary, keys...)
}
func JWTNewRevocationList(opts ...RevocationOptions) *RevocationList {
	return jwt.NewRevocationList(opts...)
}
func JWTErrorName(err error) string { return jwt.ErrorName(err) }
func JWTPyRepr(s string) string     { return jwt.PyRepr(s) }

// Type aliases for JWT types.
type (
	Object                 = jwt.Object
	Item                   = jwt.Item
	SinhaKey               = jwt.SinhaKey
	SinhaJWT               = jwt.SinhaJWT
	Token                  = jwt.Token
	TokenPair              = jwt.TokenPair
	KeyRing                = jwt.KeyRing
	RevocationList         = jwt.RevocationList
	RevocationChecker      = jwt.RevocationChecker
	KeyResolver            = jwt.KeyResolver
	SimpleKeyResolver      = jwt.SimpleKeyResolver
	EncodeOptions          = jwt.EncodeOptions
	SignOptions            = jwt.SignOptions
	EncryptOptions         = jwt.EncryptOptions
	DecodeOptions          = jwt.DecodeOptions
	DecryptOptions         = jwt.DecryptOptions
	VerifySignatureOptions = jwt.VerifySignatureOptions
	BuildClaimsOptions     = jwt.BuildClaimsOptions
	ValidateOptions        = jwt.ValidateOptions
	JWTOptions             = jwt.JWTOptions
	IssueOptions           = jwt.IssueOptions
	IssuePairOptions       = jwt.IssuePairOptions
	VerifyOptions          = jwt.VerifyOptions
	RevokeOptions          = jwt.RevokeOptions
	RevocationOptions      = jwt.RevocationOptions
	PasswordKeyOptions     = jwt.PasswordKeyOptions
)

// Type aliases for JWT errors.
type (
	JWTError                  = jwt.JWTError
	DecodeError               = jwt.DecodeError
	DecryptionError           = jwt.DecryptionError
	ExpiredTokenError         = jwt.ExpiredTokenError
	ImmatureTokenError        = jwt.ImmatureTokenError
	InvalidAudienceError      = jwt.InvalidAudienceError
	InvalidClaimError         = jwt.InvalidClaimError
	InvalidIssuerError        = jwt.InvalidIssuerError
	InvalidKeyError           = jwt.InvalidKeyError
	InvalidSignatureError     = jwt.InvalidSignatureError
	InvalidSubjectError       = jwt.InvalidSubjectError
	InvalidTokenError         = jwt.InvalidTokenError
	KeyNotFoundError          = jwt.KeyNotFoundError
	MissingClaimError         = jwt.MissingClaimError
	ReplayError               = jwt.ReplayError
	RevokedTokenError         = jwt.RevokedTokenError
	UnknownKeyIdError         = jwt.UnknownKeyIdError
	UnsupportedAlgorithmError = jwt.UnsupportedAlgorithmError
)
