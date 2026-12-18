package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const cliVersion = "1.2.0"

const mainHelp = `usage: sinha [-h] [--version] {keygen,passphrase,encrypt,decrypt,hash,hash-file,hash-verify,fingerprint,mac,mac-verify,roll,check,password,kdf,rsa,jwt,smoke} ...

Sinha experimental Sinhala-encoded cryptographic toolkit CLI.

positional arguments:
  {keygen,passphrase,encrypt,decrypt,hash,hash-file,hash-verify,fingerprint,mac,mac-verify,roll,check,password,kdf,rsa,jwt,smoke}
    keygen              Generate a 256-bit Sinhala key
    passphrase          Generate a pronounceable passphrase
    encrypt             Encrypt text or file into Sinhala ciphertext
    decrypt             Decrypt and verify Sinhala ciphertext
    hash                Compute sponge hash in Sinhala letters
    hash-file           Compute sponge hash of a file (fails if missing)
    hash-verify         Verify text or file against an expected Sinhala hash
    fingerprint         Compute 8-letter human-comparable fingerprint
    mac                 Compute keyed MAC tag
    mac-verify          Verify keyed MAC tag
    roll                Non-cryptographic rolling hash utilities
    check               GF(2^6) Sinhala-alphabet error check/correction
    password            Estimate password entropy and crack time
    kdf                 Memory-hard KDF utilities
    rsa                 Public-key encryption and signatures (RSA-OAEP / RSA-PSS)
    jwt                 Sinhala-JWT: signed / encrypted tokens (MAC + AEAD)
    smoke               Run built-in smoke self-test

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
`

func parseCommand(args []string, specs []optionSpec, help string) (*parsedArgs, bool, error) {
	p, err := parseArgs(args, specs)
	if err != nil {
		var h *helpRequest
		if errors.As(err, &h) {
			fmt.Print(help)
			return nil, true, nil
		}
		return nil, false, err
	}
	return p, false, nil
}

func checkPositionals(p *parsedArgs, min, max int, required ...string) error {
	if len(p.pos) < min {
		if len(required) > 0 {
			return usageErrorf("the following arguments are required: %s", strings.Join(required, ", "))
		}
		return usageErrorf("not enough positional arguments")
	}
	if max >= 0 && len(p.pos) > max {
		return usageErrorf("unrecognized arguments: %s", strings.Join(p.pos[max:], " "))
	}
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	code, err := executeCLI(args)
	if err == nil {
		return code
	}
	var ue *usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(os.Stderr, "usage: sinha ...\nerror: %s\n", ue.msg)
		return 2
	}
	fmt.Fprintf(os.Stderr, "error: %s\n", err)
	return 1
}

func executeCLI(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Print(mainHelp)
		return 0, nil
	}
	switch args[0] {
	case "-h", "--help":
		fmt.Print(mainHelp)
		return 0, nil
	case "--version":
		fmt.Printf("sinha %s\n", cliVersion)
		return 0, nil
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "keygen":
		return cmdKeygen(rest)
	case "passphrase":
		return cmdPassphrase(rest)
	case "encrypt":
		return cmdEncrypt(rest)
	case "decrypt":
		return cmdDecrypt(rest)
	case "hash":
		return cmdHash(rest)
	case "hash-file":
		return cmdHashFile(rest)
	case "hash-verify":
		return cmdHashVerify(rest)
	case "fingerprint":
		return cmdFingerprint(rest)
	case "mac":
		return cmdMAC(rest)
	case "mac-verify":
		return cmdMACVerify(rest)
	case "roll":
		return cmdRoll(rest)
	case "check":
		return cmdCheck(rest)
	case "password":
		return cmdPassword(rest)
	case "kdf":
		return cmdKDF(rest)
	case "rsa":
		return cmdRSA(rest)
	case "jwt":
		return cmdJWT(rest)
	case "smoke":
		return cmdSmoke(rest)
	default:
		return 0, usageErrorf("argument command: invalid choice: %q", cmd)
	}
}
