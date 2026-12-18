package cipher

import (
	"errors"
	"fmt"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

// Cipher constants.
const (
	Label      = "SINHA3.1"
	MinBits    = 64
	MinPayload = 64
)

var iv = []byte("SINHA-WRAP-v2\x00\x00\x00")

// Wrap is the Sinha duplex AEAD core. It encrypts or decrypts data (with
// associated data ad) using a 32-byte key and 16-byte nonce, returning the
// transformed data and 16-byte authentication tag.
func Wrap(key, nonce, ad, data []byte, decrypt bool) ([]byte, []byte) {
	if len(key) != 32 || len(nonce) != 16 {
		panic("Wrap requires a 32-byte key and 16-byte nonce")
	}
	var state [64]byte
	copy(state[0:16], nonce)
	copy(state[16:48], key)
	copy(state[48:64], iv)
	core.P(state[:])
	core.XORInto(state[:], 32, key)

	adPadded := make([]byte, 0, len(ad)+core.Rate)
	adPadded = append(adPadded, ad...)
	adPadded = append(adPadded, 0x80)
	for len(adPadded)%core.Rate != 0 {
		adPadded = append(adPadded, 0)
	}
	for i := 0; i < len(adPadded); i += core.Rate {
		core.XORInto(state[:], 0, adPadded[i:i+core.Rate])
		core.P(state[:])
	}
	state[63] ^= 1

	out := make([]byte, 0, len(data))
	full := len(data) - len(data)%core.Rate
	for i := 0; i < full; i += core.Rate {
		block := data[i : i+core.Rate]
		encrypted := make([]byte, core.Rate)
		for j := 0; j < core.Rate; j++ {
			encrypted[j] = block[j] ^ state[j]
		}
		out = append(out, encrypted...)
		if decrypt {
			copy(state[:core.Rate], block)
		} else {
			copy(state[:core.Rate], encrypted)
		}
		core.P(state[:])
	}
	tail := data[full:]
	size := len(tail)
	encryptedTail := make([]byte, size)
	for j := 0; j < size; j++ {
		encryptedTail[j] = tail[j] ^ state[j]
	}
	out = append(out, encryptedTail...)
	if decrypt {
		copy(state[:size], tail)
	} else {
		copy(state[:size], encryptedTail)
	}
	state[size] ^= 0x80
	core.XORInto(state[:], 16, key)
	core.P(state[:])
	tag := make([]byte, 16)
	for i := 0; i < 16; i++ {
		tag[i] = state[48+i] ^ key[16+i]
	}
	return out, tag
}

// PayloadLen returns the padded payload length for a plaintext of the given
// byte length.
func PayloadLen(plaintextLength int) int {
	payload := core.Padme(4 + plaintextLength)
	if payload < MinPayload {
		payload = MinPayload
	}
	return payload + (3-payload%3)%3
}

// CheckCost validates KDF cost parameters when a password is used.
func CheckCost(password *string, logn, passes int, unsafeLowCost bool) error {
	if password == nil {
		return nil
	}
	minimum := kdf.MinLogn
	if unsafeLowCost {
		minimum = 8
	}
	if !(minimum <= logn && logn <= kdf.MaxLogn && 1 <= passes && passes <= kdf.MaxPasses) {
		return fmt.Errorf(
			"KDF cost පරාසයෙන් පිටත: logn %d..%d, passes 1..%d (floor සඳහා unsafe_low_cost=True tests වලට පමණි)",
			minimum, kdf.MaxLogn, kdf.MaxPasses,
		)
	}
	return nil
}

// Secret resolves the 32-byte encryption secret for key/password/dual mode.
func Secret(password, key *string, salt []byte, logn, passes int, enforce, allowWeak bool) ([]byte, error) {
	if password == nil && key == nil {
		return nil, errors.New("password හෝ key (හෝ දෙකම) දෙන්න")
	}
	var keyfile []byte
	if key != nil {
		parsed, err := encoding.ParseKey(*key)
		if err != nil {
			return nil, err
		}
		keyfile = parsed
	}
	if password == nil {
		return keyfile, nil
	}
	if keyfile == nil && enforce && !allowWeak {
		bits := kdf.EstimateEntropy(*password)
		if bits < MinBits {
			return nil, kdf.NewWeakPasswordError(fmt.Sprintf(
				"Password එක දුර්වලයි (≈%.0f bits < %d). generate_passphrase() හෝ key mode / dual mode (key= ද දෙන්න).",
				bits, MinBits,
			))
		}
	}
	derived, err := kdf.DeriveKey([]byte(*password), salt, logn, passes)
	if err != nil {
		return nil, err
	}
	if keyfile == nil {
		return derived, nil
	}
	return core.XOF(append(derived, keyfile...), 32, core.DOMDual), nil
}

// AD builds the associated-data block for the AEAD wire format.
func AD(password, key *string, logn, passes int, salt, nonce []byte) []byte {
	mode := byte(0)
	if password != nil {
		mode++
	}
	if key != nil {
		mode += 2
	}
	costLog, costPasses := byte(0), byte(0)
	if password != nil {
		costLog, costPasses = byte(logn), byte(passes)
	}
	out := make([]byte, 0, len(Label)+3+len(salt)+len(nonce))
	out = append(out, Label...)
	out = append(out, mode, costLog, costPasses)
	out = append(out, salt...)
	out = append(out, nonce...)
	return out
}
