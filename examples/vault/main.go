// Command vault demonstrates password-protected text encryption with the
// Sinha AEAD cipher and memory-hard ROMix KDF.
package main

import (
	"fmt"
	"log"

	sinha "github.com/Ishanoshada/Sinha-GoLang"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	fmt.Println("== Sinha Vault: password-protected secrets ==")

	passphrase, err := sinha.GeneratePassphrase(128, 3)
	if err != nil {
		return err
	}
	fmt.Printf("Generated passphrase: %s\n", passphrase)

	// Fast demo parameters. Use the production defaults (logn=20, no
	// UnsafeLowCost) for real data.
	cfg := sinha.Config{Password: &passphrase, Logn: 8, UnsafeLowCost: true}
	secret := "Meet at 19:00 near the library."
	ciphertext, err := sinha.Encrypt(secret, cfg)
	if err != nil {
		return err
	}
	fmt.Printf("Ciphertext: %s\n", preview(ciphertext, 56))

	plaintext, err := sinha.DecryptString(ciphertext, cfg)
	if err != nil {
		return err
	}
	if plaintext != secret {
		return fmt.Errorf("round-trip mismatch")
	}
	fmt.Println("Decrypted :", plaintext)

	wrongPassphrase, err := sinha.GeneratePassphrase(128, 3)
	if err != nil {
		return err
	}
	wrongCfg := sinha.Config{Password: &wrongPassphrase, Logn: 8, UnsafeLowCost: true}
	if _, err := sinha.DecryptString(ciphertext, wrongCfg); err == nil {
		return fmt.Errorf("wrong passphrase unexpectedly decrypted the vault")
	}
	fmt.Println("Wrong passphrase rejected: true")
	fmt.Println("Vault demo OK")
	return nil
}

func preview(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
