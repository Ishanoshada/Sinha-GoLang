// Command doc-sign demonstrates RSA-OAEP hybrid encryption, RSA-PSS
// signatures, Sinhala key export/import, and sealed private keys.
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
	fmt.Println("== Sinha Doc Sign: RSA-OAEP encryption + RSA-PSS signatures ==")

	// 1024-bit keys are for fast demos only. Use >= 2048 bits in production.
	pub, priv, err := sinha.GenerateKeypair(1024, true)
	if err != nil {
		return err
	}
	fp, err := sinha.KeyFingerprint(pub)
	if err != nil {
		return err
	}
	fmt.Println("Public fingerprint:", fp)

	pubText, err := sinha.ExportPublic(pub)
	if err != nil {
		return err
	}
	importedPub, err := sinha.ImportPublic(pubText)
	if err != nil {
		return err
	}
	fmt.Println("Public key export/import: true")

	doc := "Agreement: pay 100 LKR to Alice."
	sig, err := sinha.Sign(doc, priv)
	if err != nil {
		return err
	}
	if !sinha.Verify(doc, sig, importedPub) {
		return fmt.Errorf("valid signature rejected")
	}
	if sinha.Verify(doc+" (tampered)", sig, importedPub) {
		return fmt.Errorf("tampered document accepted")
	}
	fmt.Println("Signature valid  : true")
	fmt.Println("Tampered rejected: true")

	sealed, err := sinha.EncryptPK(doc, importedPub)
	if err != nil {
		return err
	}
	opened, err := sinha.DecryptPKString(sealed, priv)
	if err != nil {
		return err
	}
	if opened != doc {
		return fmt.Errorf("hybrid decrypt mismatch")
	}
	fmt.Println("Hybrid encrypted/decrypted: true")

	passphrase, err := sinha.GeneratePassphrase(128, 3)
	if err != nil {
		return err
	}
	// Fast Sinha-KDF sealing for the demo. The default export uses scrypt.
	exportCfg := sinha.ExportPrivateConfig{KDF: "sinha", Logn: 8, UnsafeLowCost: true}
	privText, err := sinha.ExportPrivate(priv, &passphrase, exportCfg)
	if err != nil {
		return err
	}
	importCfg := sinha.ImportPrivateConfig{KDF: "sinha", Logn: 8, UnsafeLowCost: true}
	restoredPriv, err := sinha.ImportPrivate(privText, &passphrase, importCfg)
	if err != nil {
		return err
	}
	if !sinha.Verify(doc, sig, restoredPriv.Public) {
		return fmt.Errorf("restored private key mismatch")
	}
	fmt.Println("Sealed private key re-import: true")
	fmt.Println("Doc sign demo OK")
	return nil
}
