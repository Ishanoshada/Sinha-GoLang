// Command jwt-auth demonstrates signed and encrypted Sinhala-JWT tokens with
// issuer and audience validation.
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
	fmt.Println("== Sinha JWT Auth: signed and encrypted tokens ==")

	key, err := sinha.JWTGenerateKey(nil)
	if err != nil {
		return err
	}
	issuer := "sinha-demo-api"
	audience := "sinha-demo-web"
	service, err := sinha.JWTNewSinhaJWT(key, &sinha.JWTOptions{Issuer: &issuer, Audience: &audience})
	if err != nil {
		return err
	}

	subject := "user-42"
	signed, err := service.Issue(&subject, sinha.JWTObjectOf("role", "admin", "scope", "notes:read"))
	if err != nil {
		return err
	}
	claims, err := service.Verify(signed)
	if err != nil {
		return err
	}
	role, _ := claims.Get("role")
	sub, _ := claims.Get("sub")
	fmt.Println("Signed token preview:", preview(signed, 36))
	fmt.Println("Verified subject    :", sub)
	fmt.Println("Verified role       :", role)

	otherAudience := "other-app"
	otherService, err := sinha.JWTNewSinhaJWT(key, &sinha.JWTOptions{Issuer: &issuer, Audience: &otherAudience})
	if err != nil {
		return err
	}
	if _, err := otherService.Verify(signed); err == nil {
		return fmt.Errorf("wrong audience unexpectedly accepted")
	}
	fmt.Println("Wrong audience rejected: true")

	encService, err := sinha.JWTNewSinhaJWT(key, &sinha.JWTOptions{
		Issuer: &issuer, Audience: &audience, Mode: "encrypt", Encoding: "b64",
	})
	if err != nil {
		return err
	}
	secretToken, err := encService.Issue(&subject, sinha.JWTObjectOf("secret", "launch-code-7"))
	if err != nil {
		return err
	}
	secretClaims, err := encService.Verify(secretToken)
	if err != nil {
		return err
	}
	secret, _ := secretClaims.Get("secret")
	fmt.Println("Encrypted (b64) token:", preview(secretToken, 40))
	fmt.Println("Decrypted claim     :", secret)
	fmt.Println("JWT auth demo OK")
	return nil
}

func preview(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
