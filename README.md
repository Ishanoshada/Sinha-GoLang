# sinha (Go)

**Sinha (`v1.2.0`)** is a zero-dependency Go port of the Sinha cryptographic and encoding toolkit, built around a custom **512-bit wide-trail SPN (`SinhaPerm`)** and **sponge XOF**, encoding keys, ciphertexts, hashes, and MAC tags into a **64-letter Sinhala alphabet**.

It is a full Go port of the upstream Python package `sinha` v1.2.0 and produces the same wire format (ciphertexts, hashes, MACs, Sinhala key text, RSA key text/signatures and Sinhala-JWT tokens). It mirrors the API surface as closely as practical using only the Go standard library.

> **Experimental:** Sinha has not received independent cryptanalysis. Use a vetted cryptographic library for real secrets.

## Highlights

- **Authenticated Encryption (`cipher.Encrypt`, `cipher.Decrypt`, `cipher.SinhaCipher`):** Duplex sponge AEAD with a 128-bit authentication tag, Padme length bucketing, and support for **Key**, **Password** (memory-hard `ROMix` KDF, 64 MiB default), and **Dual (Password + Key)** modes.
- **Public-Key Crypto (`rsa.GenerateKeypair`, `rsa.EncryptPK`, `rsa.DecryptPK`, `rsa.Sign`, `rsa.Verify`):** RSA-OAEP hybrid encryption and RSA-PSS signatures built on the Sinha sponge, with Sinhala-letter key text, checksums, and `scrypt`-sealed private keys by default. Prime search and scrypt are implemented in pure Go.
- **Hashing & Authentication (`hashing.Hash`, `hashing.MAC`, `hashing.MACVerify`, `hashing.SinhaHash`):** NFC-normalized 258-bit streaming sponge hash, 132-bit keyed MAC with constant-time verification, and 48-bit human-comparable fingerprints.
- **Fast Search & Typo Recovery (`hashing.SinhaRoll`, `encoding.WithCheck`, `encoding.VerifyCheck`, `encoding.CorrectCheck`):** Non-cryptographic 61-bit polynomial rolling hash and GF(2^6) single-symbol error-correcting / double-error-detecting check codes.
- **Sinhala-JWT (`jwt` package):** signed (MAC), encrypted (AEAD), and nested JSON Web Tokens with key rotation, revocation, claim validation, and refresh-token reuse detection.
- **Full CLI:** `sinha` command covering encrypt/decrypt, hash/MAC, rolling hash, check codes, KDF/password tools, RSA, and JWT.
- **Zero external dependencies:** Go standard library only (`go 1.22` or newer); no cgo required on desktop targets.

## Install

As a library:

```shell
go get github.com/Ishanoshada/Sinha-GoLang@v1.2.0
```

As a CLI:

```shell
go install github.com/Ishanoshada/Sinha-GoLang/cmd/sinha@v1.2.0
sinha --version
sinha smoke
```

Or from a local checkout:

```shell
git clone https://github.com/Ishanoshada/Sinha-GoLang.git
cd Sinha-GoLang
go build -o sinha ./cmd/sinha
./sinha smoke
```

Prebuilt archives for Windows, Linux, macOS, FreeBSD and Android are attached to each GitHub Release by the release workflow.

## Quick Start

```go
package main

import (
	"fmt"
	"log"

	sinha "github.com/Ishanoshada/Sinha-GoLang"
)

func main() {
	// Sinhala key mode (256-bit key encoded as 44 Sinhala letters)
	key, err := sinha.GenerateKey(11)
	if err != nil {
		log.Fatal(err)
	}
	token, err := sinha.Encrypt("ආයුබෝවන්, Hello!", sinha.Config{Key: &key})
	if err != nil {
		log.Fatal(err)
	}
	plain, err := sinha.DecryptString(token, sinha.Config{Key: &key})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(plain)

	// Password mode (fast-test parameters; production default is logn=20)
	passphrase, err := sinha.GeneratePassphrase(128, 3)
	if err != nil {
		log.Fatal(err)
	}
	cfg := sinha.Config{Password: &passphrase, Logn: 8, UnsafeLowCost: true}
	secret, err := sinha.Encrypt("secret message", cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(sinha.DecryptString(secret, cfg))

	// Hashing / MAC
	digest, _ := sinha.Hash("ශ්‍රී ලංකා", 43, 8, true)
	tag, _ := sinha.MAC("secret-key", "hello world", 22)
	ok, _ := sinha.MACVerify("secret-key", "hello world", tag, 22)
	fmt.Println(digest, tag, ok) // ok == true

	// Sinhala-JWT
	jwtKey, _ := sinha.JWTGenerateKey(nil)
	claims := sinha.JWTObjectOf("role", "admin", "sub", "user-42")
	jwtToken, _ := sinha.JWTEncode(claims, jwtKey, sinha.EncodeOptions{ExpiresIn: "15m"})
	decoded, _ := sinha.JWTDecode(jwtToken, jwtKey)
	fmt.Println(decoded.Keys())
}
```

The root package `github.com/Ishanoshada/Sinha-GoLang` is a convenience facade. The implementation is split into focused subpackages:

```go
import (
	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
	"github.com/Ishanoshada/Sinha-GoLang/rsa"
	"github.com/Ishanoshada/Sinha-GoLang/jwt"
)
```

Go-idiomatic names are used: exported identifiers are capitalised, invalid user input returns `(T, error)` where practical, and inputs accept Go `string`, `[]byte`, or values convertible by the underlying package (`any` where the Python API accepts multiple types).

## CLI Commands

```shell
# Keys & passphrases
sinha keygen
sinha passphrase --bits 128

# Encrypt & decrypt (key, password, dual, or file mode)
sinha encrypt "ආයුබෝවන්, Hello!" -k "<44-letter-key>"
sinha decrypt "<ciphertext>" -k "<44-letter-key>"
sinha encrypt -f secret.bin -k "<44-letter-key>" -o secret.enc
sinha decrypt -f secret.enc -k "<44-letter-key>" --bytes -o secret.bin
sinha encrypt "secret" -p "<passphrase>" --logn 8 --unsafe-low-cost
sinha decrypt "<ciphertext>" -p "<passphrase>" --logn 8 --unsafe-low-cost

# Hash, fingerprint & MAC verification
sinha hash "ශ්‍රී ලංකා" --group 8
sinha hash README.md
sinha hash-file README.md
sinha hash-verify "<hash>" README.md
sinha fingerprint "ishan"
sinha mac "secret-key" "hello world"
sinha mac-verify "secret-key" "<mac-tag>" "hello world"

# Rolling hash & GF(2^6) check codes
sinha roll --seed demo hash "abc"
sinha roll --seed demo bucket "key-1" --buckets 1024
sinha roll --seed demo find "ශ්‍රී ලංකාව ශ්‍රී ලංකා" "ශ්‍රී ලංකා"
sinha check encode "කඛගඝඞඅආ"
sinha check verify "<encoded>"
sinha check correct "<typo>"

# Password strength & KDF utilities
sinha password check "MySecret123!"
sinha kdf calibrate --seconds 2.0
sinha kdf derive "password" "salt" --logn 10 --passes 1

# RSA public-key crypto
sinha rsa keygen --pub-out alice.pub --priv-out alice.key -p "<passphrase>"
sinha rsa fingerprint --pub alice.pub
sinha rsa encrypt --pub alice.pub --text "ආයුබෝවන්"
sinha rsa decrypt --priv alice.key -p "<passphrase>" --text "<ciphertext>"
sinha rsa sign --priv alice.key -p "<passphrase>" --text "pay 100 LKR"
sinha rsa verify --pub alice.pub --sig "<signature>" --text "pay 100 LKR"   # exit 0 or 1

# Sinhala-JWT
sinha jwt keygen --out alice.jwt.key
sinha jwt keyinfo --key-file alice.jwt.key
sinha jwt encode --key-file alice.jwt.key --claims '{"role":"admin"}' --sub user-42 --exp 15m
sinha jwt decode --key-file alice.jwt.key "<token>"
sinha jwt inspect "<token>"
sinha jwt recode "<token>" --sinhala
```

CLI flags, output, and exit codes follow the Python reference (`0` success, `1` operational/invalid token, `2` usage errors).

> **Private-key sealing:** `rsa keygen -p .` seals the key with **`scrypt`** (128 MiB, logn=17) by default. Use `--kdf sinha` for the pure-Sinha `ROMix` KDF and pass the same `--logn`/`--unsafe-low-cost` on open. Tune scrypt with `--scrypt-logn` (15-22).

---

## Encrypt & Decrypt

All encryption functions authenticate ciphertext with a 128-bit AEAD tag, apply Padme length bucketing, and encode output as Sinhala-alphabet letter groups.

### 1. Key Mode (`SinhaCipher` and functional API)

```go
key, _ := sinha.GenerateKey(11) // 256-bit key encoded as 44 Sinhala letters

c := sinha.NewSinhaCipher(nil, &sinha.Config{Key: &key})
token, err := c.EncryptDefault("ආයුබෝවන්, Hello!")
if err != nil {
	log.Fatal(err)
}
plain, err := c.DecryptString(token)
if err != nil {
	log.Fatal(err)
}

rawToken, _ := sinha.Encrypt([]byte{0x00, 0x01, 0x62, 0x69, 0x6e}, sinha.Config{Key: &key})
rawOut, _ := sinha.Decrypt(rawToken, sinha.Config{Key: &key})
_ = rawOut
```

### 2. Password Mode (Memory-hard KDF)

Password mode uses the ROMix KDF (`kdf.MinLogn = 20`, 64 MiB default) and rejects weak passwords (`< 64` estimated bits) with `*kdf.WeakPasswordError`.

```go
passphrase, _ := sinha.GeneratePassphrase(128, 3)
cfg := sinha.Config{Password: &passphrase, Logn: 8, UnsafeLowCost: true} // tests only
token, err := sinha.Encrypt("secret message", cfg)
plain, err := sinha.DecryptString(token, cfg)
```

Use `kdf.Calibrate(2.0)` to select `[logn, passes]` for your machine. Never use `UnsafeLowCost: true` to protect real data.

### 3. Dual Mode (Password + Key) & Tamper Rejection

```go
key, _ := sinha.GenerateKey(11)
passphrase, _ := sinha.GeneratePassphrase(128, 3)
dual := sinha.NewSinhaCipher(&passphrase, &sinha.Config{Key: &key, Logn: 8, UnsafeLowCost: true})
token, _ := dual.Encrypt("dual-protected data")
_ = token // Any modification or wrong credential returns an error from dual.Decrypt.
```

### 4. RSA Public-Key Mode

A hybrid construction: a random **256-bit session key** is wrapped with **RSA-OAEP**, and the message itself is encrypted with the Sinha duplex AEAD. Signatures use **RSA-PSS**. Both OAEP and PSS use `core.XOF` as the hash and mask function on domains 11-15.

```go
pub, priv, err := sinha.GenerateKeypair(2048, false)
if err != nil {
	log.Fatal(err)
}
pubText, _ := sinha.ExportPublic(pub)
passphrase, _ := sinha.GeneratePassphrase(128, 3)
privText, _ := sinha.ExportPrivate(priv, &passphrase)
fp, _ := sinha.KeyFingerprint(pub)
fmt.Println("Fingerprint:", fp)

token, _ := sinha.EncryptPK("ආයුබෝවන්", pub)
plain, _ := sinha.DecryptPKString(token, priv)
fmt.Println(plain)

sig, _ := sinha.Sign("pay 100 LKR", priv)
fmt.Println(sinha.Verify("pay 100 LKR", sig, pub)) // true
fmt.Println(sinha.Verify("pay 900 LKR", sig, pub)) // false

same, _ := sinha.ImportPublic(pubText)
_ = same
```

**Key-file password KDF:**

- **Default:** pure-Go `scrypt` (128 MiB, logn=17). About 0.4 s per open on a typical laptop.
- **Pure-Sinha option:** `KDF: "sinha"` (ROMix; use `Logn`/`UnsafeLowCost` for tests).
- **Detection on load:** auto-detected from the key file header, so no `kdf` flag is needed to *open* a key. For a Sinha-KDF key, pass the same `logn`/`unsafeLowCost` used to create it.
- **Safety floor:** moduli below **1024 bits** are rejected even with `unsafeSmall=true`; the default floor is 2048 bits. Damaged headers fail fast.
- **Failure oracle:** every decrypt failure returns the same `*rsa.SinhaRSAError`.

---

## Sinhala-JWT

The `jwt` package is a zero-dependency JSON Web Token implementation signed with the Sinha **MAC** and encrypted with the Sinha **AEAD** (signed `SJWT`, encrypted `SJWE`, or nested). Tokens are Sinhala letters by default, or ASCII (`Encoding: "b64"`) for HTTP headers/cookies.

```go
key, _ := jwt.GenerateKey(nil)
claims := jwt.ObjectOf("role", "admin", "sub", "user-42")
token, _ := jwt.Encode(claims, key, jwt.EncodeOptions{ExpiresIn: "15m"})
decoded, _ := jwt.Decode(token, key)

secret, _ := jwt.Encode(jwt.ObjectOf("ssn", "..."), key, jwt.EncodeOptions{Mode: "encrypt"})
nested, _ := jwt.Encode(jwt.ObjectOf("x", 1), key, jwt.EncodeOptions{Mode: "nested", Encoding: "b64"})

issuerName, audience := "api", "web"
issuer, _ := jwt.NewSinhaJWT(key, &jwt.JWTOptions{Issuer: &issuerName, Audience: &audience})
pair, _ := issuer.IssuePair("user-42", nil)
pair2, _ := issuer.Refresh(pair.Refresh)
```

Highlights: key separation (MAC/AEAD sub-keys), strict canonical decoding, algorithm allow-lists, `exp` required by default, `kid` key rotation (`jwt.KeyRing`), revocation + one-time tokens, `jwt.Recode` (Sinhala ↔ ASCII, no key), refresh-token reuse detection, and a full `sinha jwt` CLI (keygen, keyinfo, encode/sign/encrypt, decode/verify/decrypt, inspect, recode, rekey, pair).

On the root facade, JWT helpers use a `JWT` prefix (`JWTEncode`, `JWTDecode`, `JWTFromSinhaKeyText`, ...) so they do not collide with cipher/RSA names. Prefer the `jwt` subpackage for JWT-heavy code.

---

## Hash & Hash Check

### 1. Sponge Hash, Streaming (`SinhaHash`), and Fingerprint

```go
digest, _ := sinha.Hash("ශ්‍රී ලංකා", 43, 8, true) // 43 letters = 258 bits

h, _ := sinha.NewSinhaHash([]byte("hello "), sinha.DOMHash, true)
copy := h.Copy()
h.Update("world")
copy.Update("world")
letters, _ := h.Letters(43, 8)

fp, _ := sinha.Fingerprint("ishan", 8) // 8 letters / 48-bit, not collision-resistant
```

### 2. Keyed MAC Verification

```go
tag, _ := sinha.MAC("secret-key", "hello world", 22)
fmt.Println(sinha.MACVerify("secret-key", "hello world", tag, 22)) // true
fmt.Println(sinha.MACVerify("wrong-key", "hello world", tag, 22))  // false
```

### 3. Rolling Hash (`SinhaRoll`, non-cryptographic)

```go
roll, _ := sinha.NewSinhaRoll("demo", true)
hash, _ := roll.Hash("abc") // uint64 (61-bit)
bucket, _ := roll.Bucket("key-1", 1024)
matches := roll.FindAll("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා")
```

### 4. Sinhala-Letter Error Check & Correction (`GF(2^6)`)

Detects double-symbol errors and corrects any single-symbol typo for strings made exclusively of characters from `encoding.Alphabet`:

```go
coded, _ := sinha.WithCheck("කඛගඝඞඅආ")
valid, _ := sinha.VerifyCheck(coded)
fixed, status, _ := sinha.CorrectCheck(typo) // status: "ok", "corrected@<n>", "uncorrectable"
```

---

## Compatibility with the Python Reference

This port targets the Python `sinha` v1.2.0 wire format and was validated against the upstream known-answer tests (`testdata/core_kat.json`) and cross-language interop checks against the PyPI-installed `Sinha==1.2.0` package:

```shell
go run ./scripts/interop                 # PyPI-installed Sinha package (1.2.0)
go run ./scripts/interop --source local  # local Python reference checkout (default ../sinha)
go run ./scripts/interop --path ../sinha
```

The interop script checks deterministic hashes, MACs, check codes, rolling hash, KDF, key text, key-mode/password-mode/raw-byte ciphertexts, RSA public/private key text, hybrid encryption, signatures, Sinha-JWT keys, and signed/encrypted/nested tokens in both directions.

Try Sinha in the browser at **<https://sinha.ishanoshada.com>**; the web app source lives at <https://github.com/ishanoshada/Sinha-Web>.

**Known differences (Go ergonomics):**

- Exported Go names are idiomatic (`Hash`, `EncryptPK`, `GenerateKeypair`) rather than snake_case; subpackages mirror the Python module layout. The root facade prefixes JWT helpers with `JWT`.
- Invalid user input returns an error instead of raising exceptions. `rsa.Verify` returns `bool` and never panics.
- `SinhaRoll.Hash` returns `uint64` (values reach 61 bits); format with `strconv.FormatUint` for decimal output.
- RSA prime search/key generation is pure Go (`crypto/rand` + Miller-Rabin) instead of delegating to OpenSSL; `scrypt` is also implemented in pure Go. Key generation timing differs from Python/Node, but keys and wire formats interoperate.
- `encoding`/`hashing` APIs accept `string` or `[]byte` where the Python reference accepts text/bytes. NFC normalization uses generated Unicode 15.1 tables and requires no external dependency.
- Go's `big.Int` arithmetic is not constant-time, and the pure-Go RSA implementation is not designed as a side-channel-hardened boundary. Use a vetted library for real secrets.
- No dependency on Python, cgo, or any third-party Go module at runtime.

---

## Example Apps

Five runnable example apps live under `examples/` and show end-to-end usage of the library. Each app is a standalone `main` package with no external dependencies:

| App | What it demonstrates | Run |
|---|---|---|
| `examples/vault` | Password-mode AEAD with ROMix KDF, passphrase generation, round-trip decryption, and wrong-passphrase rejection | `go run ./examples/vault` |
| `examples/file-lock` | Key-mode encryption of raw file bytes, encrypted file write/read, round-trip verification, and wrong-key rejection | `go run ./examples/file-lock` |
| `examples/jwt-auth` | Signed and encrypted Sinhala-JWT tokens, issuer/audience validation, and audience mismatch rejection | `go run ./examples/jwt-auth` |
| `examples/doc-sign` | RSA-OAEP hybrid encryption, RSA-PSS signing/verification, Sinhala key export/import, and sealed private-key reload | `go run ./examples/doc-sign` |
| `examples/integrity` | Sponge hash, fingerprint, keyed MAC verification, GF(2^6) typo correction, and rolling-hash search | `go run ./examples/integrity` |

Run all five:

```shell
for app in vault file-lock jwt-auth doc-sign integrity; do
  go run "./examples/$app"
done
```

> The examples use fast demo parameters (`logn=8`, `UnsafeLowCost: true`, 1024-bit RSA). For real data, use the default costs and at least 2048-bit RSA keys.

---

## Modules

- `github.com/Ishanoshada/Sinha-GoLang` (root): convenience facade re-exporting the most common API (`Version = "1.2.0"`).
- `core`: constants (`Rounds`, `Rate`, `TagLen`, `M64`), GF(2^8) arithmetic, `SinhaPerm` SPN, sponge XOF
- `encoding`: Sinhala 6-bit alphabet encoding / key helpers and GF(2^6) single-symbol error detection/correction
- `kdf`: memory-hard ROMix derivation, password strength, `Calibrate`, `CrackTime`, `GeneratePassphrase`
- `cipher`: duplex AEAD wrap, Padme padding, `Encrypt`, `Decrypt`, `SinhaCipher`
- `hashing`: streaming sponge hash, MAC, fingerprint, `SinhaRoll`
- `rsa`: `PublicKey`/`PrivateKey`, keygen, Sinhala-letter import/export, `scrypt`/Sinha password sealing, OAEP hybrid encryption, PSS signatures
- `jwt`: Sinhala-JWT — `Sign`/`Encode`/`Encrypt` (signed, encrypted, nested), `SinhaKey`/`KeyRing`, claims, codec, revocation, `SinhaJWT`, CLI
- `cmd/sinha`: command-line interface entry point for `sinha`
- `internal/nfc`: generated Unicode 15.1 NFC normalization tables
- `scripts/interop`: cross-language interoperability check against Python `Sinha` 1.2.0
- `scripts/benchmark`: benchmark suite for release notes and local profiling

## Benchmarks

```shell
go run ./scripts/benchmark                      # full run, GitHub-flavoured Markdown to stdout
go run ./scripts/benchmark --quick              # CI smoke run (skips 1 MB, fewer repeats)
go run ./scripts/benchmark --only rsa jwt
go run ./scripts/benchmark --json benchmark_results.json > benchmark_results.md
```

`scripts/benchmark` mirrors the Python reference's benchmark suite (`aead`, `kdf`, `rsa`, and `jwt` sections). On release, the GitHub Actions workflow runs the quick benchmark on Linux and Windows and embeds the Markdown results for both platforms in the GitHub Release notes between `<!-- benchmark:start -->` and `<!-- benchmark:end -->` markers. macOS (`darwin`) binaries are cross-compiled on Ubuntu, so no macOS runner is used.

## Release Builds

The release workflow (`.github/workflows/release.yml`) runs on GitHub Release `published` or manual `workflow_dispatch`, checks that the tag matches `Version` (`1.2.0`), runs tests, builds and uploads the following artifacts to the release:

| Target | GOOS / GOARCH | Notes |
|---|---|---|
| `linux-386` | `linux/386` | 32-bit x86 Linux |
| `linux-amd64` | `linux/amd64` | 64-bit x86_64 Linux |
| `linux-armv7` | `linux/arm` (`GOARM=7`) | 32-bit ARM |
| `linux-arm64` | `linux/arm64` | 64-bit ARM |
| `linux-riscv64` | `linux/riscv64` | RISC-V 64-bit |
| `windows-386` | `windows/386` | 32-bit x86 Windows |
| `windows-amd64` | `windows/amd64` | 64-bit x86_64 Windows |
| `windows-arm64` | `windows/arm64` | Windows on ARM64 |
| `darwin-amd64` | `darwin/amd64` | Intel macOS (cross-compiled on Ubuntu) |
| `darwin-arm64` | `darwin/arm64` | Apple Silicon macOS (cross-compiled on Ubuntu) |
| `freebsd-amd64` | `freebsd/amd64` | FreeBSD x86_64 |
| `android-arm64` | `android/arm64` | Android ARM64 |

Archives contain the `sinha` binary (`.exe` on Windows), `README.md`, `LICENSE`, and `SECURITY.md`, together with a release-wide `SHA256SUMS.txt`.

## Tests

```shell
go test ./...                 # all package tests (core KATs, RSA, JWT, CLI, interop vectors)
go vet ./...
go run ./cmd/sinha smoke      # built-in smoke self-test
go run ./scripts/interop      # cross-check against PyPI Sinha 1.2.0
go run ./scripts/benchmark --quick
```

## Companion Projects

`sinha` ships in multiple languages against the same wire format:

| Project | Install | Source |
|---|---|---|
| **Website** | — | <https://sinha.ishanoshada.com> |
| **Web app** | — | <https://github.com/ishanoshada/Sinha-Web> |
| **Python** | `pip install Sinha` | <https://github.com/Ishanoshada/Sinha> |
| **Node.js** | `npm install @ishanoshada/sinha` | <https://github.com/Ishanoshada/Sinha-Node> |
| **Go** (this port) | `go get github.com/Ishanoshada/Sinha-GoLang` | <https://github.com/Ishanoshada/Sinha-GoLang> |
| **Rust** | `cargo add sinha` | <https://github.com/Ishanoshada/Sinha-Rust> |
| **C++** | Release ZIPs (`sinha.exe` / `sinha`, headers, DLL / `.so`) | <https://github.com/Ishanoshada/Sinha-C-plus-plus> |

## Open Cryptanalysis Challenge

Think you can crack `SinhaPerm`, recover a key, forge a 128-bit AEAD / MAC / RSA-PSS tag, or collide `sinhaHash` faster than brute force? Please try. If you find a flaw, send a short PoC or write-up to **ishan.kodithuwakku.official@gmail.com**.

## Credits

- **Author:** Ishan Oshada — [ishanoshada.com](https://ishanoshada.com)
- **Upstream Python reference:** [github.com/ishanoshada/Sinha](https://github.com/ishanoshada/Sinha)
- **Node.js port:** [github.com/Ishanoshada/Sinha-Node](https://github.com/Ishanoshada/Sinha-Node)
- **Go port:** this repository (`Sinha-GoLang`)
- **C++ port:** [github.com/Ishanoshada/Sinha-C-plus-plus](https://github.com/Ishanoshada/Sinha-C-plus-plus)

  ![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/sinha)
