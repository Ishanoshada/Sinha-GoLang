// Command integrity demonstrates sponge hashing, keyed MAC verification,
// GF(2^6) check-code correction, and rolling-hash search.
package main

import (
	"fmt"
	"log"

	sinha "github.com/Ishanoshada/Sinha-GoLang"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	fmt.Println("== Sinha Integrity: hash, MAC, typo correction, rolling hash ==")

	message := "Sinha integrity check demo"
	digest, err := sinha.Hash(message, 43, 8, true)
	if err != nil {
		return err
	}
	fp, err := sinha.Fingerprint(message, 8)
	if err != nil {
		return err
	}
	fmt.Println("Hash        :", digest)
	fmt.Println("Fingerprint :", fp)

	tag, err := sinha.MAC("demo-mac-key", message, 22)
	if err != nil {
		return err
	}
	ok, err := sinha.MACVerify("demo-mac-key", message, tag, 22)
	if err != nil {
		return err
	}
	bad, err := sinha.MACVerify("demo-mac-key", message+"!", tag, 22)
	if err != nil {
		return err
	}
	if !ok || bad {
		return fmt.Errorf("MAC verification mismatch")
	}
	fmt.Printf("MAC tag     : %s\n", tag)
	fmt.Println("MAC valid   : true | tampered rejected: true")

	// GF(2^6) single-symbol correction over the Sinhala alphabet.
	checkInput := "\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86"
	coded, err := encoding.WithCheck(checkInput)
	if err != nil {
		return err
	}
	valid, err := encoding.VerifyCheck(coded)
	if err != nil {
		return err
	}
	runes := []rune(coded)
	runes[3] = '\u0d9a' // introduce a single-symbol typo
	typo := string(runes)
	fixed, status, err := encoding.CorrectCheck(typo)
	if err != nil {
		return err
	}
	if !valid || fixed != coded {
		return fmt.Errorf("check correction failed")
	}
	fmt.Printf("Check coded : %s (valid=%v)\n", coded, valid)
	fmt.Printf("Corrected   : %s [%s]\n", fixed, status)

	roll, err := sinha.NewSinhaRoll("demo-seed", true)
	if err != nil {
		return err
	}
	h, err := roll.Hash("sinha")
	if err != nil {
		return err
	}
	bucket, err := roll.Bucket("key-1", 1024)
	if err != nil {
		return err
	}
	matches := roll.FindAll("sinha golang sinha toolkit", "sinha")
	fmt.Printf("Roll hash   : %d | bucket: %d | matches: %v\n", h, bucket, matches)
	fmt.Println("Integrity demo OK")
	return nil
}
