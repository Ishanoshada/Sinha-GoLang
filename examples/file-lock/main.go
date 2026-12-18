// Command file-lock demonstrates key-mode AEAD encryption of raw file bytes.
package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"

	sinha "github.com/Ishanoshada/Sinha-GoLang"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	fmt.Println("== Sinha File Lock: key-mode binary encryption ==")

	key, err := sinha.GenerateKey(11)
	if err != nil {
		return err
	}
	fmt.Printf("Sinhala key: %s\n", key)

	dir, err := os.MkdirTemp("", "sinha-file-lock-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	plainPath := filepath.Join(dir, "secret.txt")
	encPath := filepath.Join(dir, "secret.sinha")
	decPath := filepath.Join(dir, "secret.out")
	plain := []byte("Confidential file contents.\nLine 2.\n")
	if err := os.WriteFile(plainPath, plain, 0o600); err != nil {
		return err
	}

	data, err := os.ReadFile(plainPath)
	if err != nil {
		return err
	}
	cfg := sinha.Config{Key: &key, Group: 8}
	token, err := sinha.Encrypt(data, cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(encPath, []byte(token), 0o600); err != nil {
		return err
	}

	encText, err := os.ReadFile(encPath)
	if err != nil {
		return err
	}
	out, err := sinha.Decrypt(string(encText), cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(decPath, out, 0o600); err != nil {
		return err
	}

	restored, err := os.ReadFile(decPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(plain, restored) {
		return fmt.Errorf("file round-trip mismatch")
	}
	fmt.Printf("Plaintext bytes : %d\n", len(plain))
	fmt.Printf("Ciphertext chars: %d\n", len([]rune(token)))
	fmt.Println("Round-trip match: true")

	wrongKey, err := sinha.GenerateKey(11)
	if err != nil {
		return err
	}
	wrongCfg := sinha.Config{Key: &wrongKey, Group: 8}
	if _, err := sinha.Decrypt(string(encText), wrongCfg); err == nil {
		return fmt.Errorf("wrong key unexpectedly decrypted the file")
	}
	fmt.Println("Wrong key rejected: true")
	fmt.Println("File lock demo OK")
	return nil
}
