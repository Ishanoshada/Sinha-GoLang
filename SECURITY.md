# Security Policy

## Supported Versions

Sinha is an experimental cryptographic toolkit. Security updates are applied to the latest released version only.

| Version | Supported          |
| ------- | ------------------ |
| 1.2.x   | :white_check_mark: |
| < 1.2   | :x:                |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

If you believe you have found a security flaw in Sinha — including but not limited to:

- Weaknesses in `SinhaPerm`, the sponge XOF, AEAD wrap, or tag verification
- Key recovery, forgery, or collision attacks on `sinhaHash` / `sinhaMac`
- KDF (ROMix) weaknesses or parameter bypasses
- Encoding, padding, or Padme bucketing flaws
- Sinhala-JWT claim validation, key separation, or token-confusion issues
- RSA-OAEP / RSA-PSS composition, pure-Go prime generation, scrypt, or key-sealing issues
- CLI, file-handling, or terminal-escaping issues in this Go port

please report it privately.

### How to Report

Send a short write-up or proof-of-concept to:

**ishan.kodithuwakku.official@gmail.com**

Include, where possible:

- Affected component and version (`github.com/Ishanoshada/Sinha-GoLang` 1.2.x)
- Description of the issue and its impact
- Steps to reproduce or a minimal PoC
- Any suggested fix or mitigation

You may also use GitHub's **private vulnerability reporting** feature on the repository if enabled.

### What to Expect

- **Acknowledgement** within 72 hours of your report
- **Initial assessment** (accepted / needs more info / declined) within 7 days
- **Status updates** as the issue is investigated and fixed
- **Credit** in the release notes for accepted reports, unless you prefer to remain anonymous

### Scope

In scope:

- The `sinha` Go module and `sinha` CLI (`1.2.x`)
- Cryptographic and encoding logic in `core`, `encoding`, `cipher`, `hashing`, `kdf`, `rsa`, `jwt`, and `internal/nfc`
- Wire-format interoperability with the Python reference and other ports

Out of scope:

- Issues requiring physical access to a victim's device
- Social engineering
- Denial-of-service via resource exhaustion or very large inputs beyond documented limits
- Reports that only state "custom crypto is bad" without a concrete attack or PoC
- Vulnerabilities in the Go toolchain or operating system (report those upstream)
- Side-channel attacks that require the attacker to already co-run code in the same Go process. This port uses constant-time comparison for tags, but Go's `big.Int` arithmetic and the pure-Go RSA/scrypt implementations are not designed as a constant-time cryptographic boundary against local attackers.

### Research Notice

Sinha has **not** received independent third-party cryptanalysis. Internal design checks and known-answer tests are not a security proof. An open cryptanalysis challenge is maintained in the upstream Python repository (`crack-try/`); successful breaks with a PoC are welcome and will be credited.

Use a standard, reviewed cryptographic library for real secrets.
