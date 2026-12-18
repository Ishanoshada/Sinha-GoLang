package main

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
	"github.com/Ishanoshada/Sinha-GoLang/rsa"
)

const smokeHelp = `usage: sinha smoke [-h]

Run built-in smoke self-test
`

func padRunes(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func cmdSmoke(args []string) (int, error) {
	_, done, err := parseCommand(args, []optionSpec{}, smokeHelp)
	if err != nil {
		return 0, err
	}
	if done {
		return 0, nil
	}

	fmt.Println("== hash ==")
	for _, msg := range []string{
		"hello world",
		"ishan",
		"\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf",
		"\u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca",
	} {
		h, err := hashing.Hash(msg, hashing.HashLetters, 8, true)
		if err != nil {
			return 0, err
		}
		fmt.Printf("%s -> %s\n", padRunes(msg, 14), h)
	}
	fp, err := hashing.Fingerprint("ishan", 8)
	if err != nil {
		return 0, err
	}
	fmt.Println("fingerprint(ishan):", fp)
	tag, err := hashing.MAC("key", "hello", 22)
	if err != nil {
		return 0, err
	}
	okGood, err := hashing.MACVerify("key", "hello", tag, 22)
	if err != nil {
		return 0, err
	}
	okWrong, err := hashing.MACVerify("x", "hello", tag, 22)
	if err != nil {
		return 0, err
	}
	fmt.Println("mac verify:", formatBool(okGood), "| wrong key:", formatBool(okWrong))

	fmt.Println("\n== encrypt/decrypt ==")
	key, err := encoding.GenerateKey(11)
	if err != nil {
		return 0, err
	}
	ct, err := cipher.Encrypt("hello world", cipher.Config{Key: &key})
	if err != nil {
		return 0, err
	}
	pt, err := cipher.DecryptString(ct, cipher.Config{Key: &key})
	if err != nil {
		return 0, err
	}
	fmt.Println("key mode  :", pt)
	passphrase, err := kdf.GeneratePassphrase(128, 3)
	if err != nil {
		return 0, err
	}
	fmt.Println("passphrase:", passphrase)
	ct, err = cipher.Encrypt("\u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca", cipher.Config{
		Password: &passphrase, Logn: 8, Passes: 1, UnsafeLowCost: true,
	})
	if err != nil {
		return 0, err
	}
	pt, err = cipher.DecryptString(ct, cipher.Config{
		Password: &passphrase, Logn: 8, Passes: 1, UnsafeLowCost: true,
	})
	if err != nil {
		return 0, err
	}
	fmt.Println("password  :", pt)

	fmt.Println("\n== roll & check ==")
	roller, err := hashing.NewSinhaRoll("demo", true)
	if err != nil {
		return 0, err
	}
	bucket, err := roller.Bucket("\u0d9a\u0dad\u0dcf\u0dc0\u0dc3\u0dca", 1009)
	if err != nil {
		return 0, err
	}
	fmt.Println("roll bucket:", bucket)
	hits := roller.FindAll(
		"\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf\u0dc0 \u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf",
		"\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf",
	)
	parts := make([]string, len(hits))
	for i, v := range hits {
		parts[i] = fmt.Sprintf("%d", v)
	}
	fmt.Println("find_all   :", "["+strings.Join(parts, ", ")+"]")

	demo := "\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86"
	coded, err := encoding.WithCheck(demo)
	if err != nil {
		return 0, err
	}
	checkOK, err := encoding.VerifyCheck(coded)
	if err != nil {
		return 0, err
	}
	fixedCheck, statusCheck, err := encoding.CorrectCheck(coded)
	if err != nil {
		return 0, err
	}
	fmt.Printf("check ok   : %s | correct    : %s [%s]\n", formatBool(checkOK), fixedCheck, statusCheck)
	fmt.Printf("demo       : %s  ->  %s  (2 check letters)\n", demo, coded)

	codedRunes := []rune(coded)
	replacement := "\u0d85"
	if string(codedRunes[3]) == "\u0d85" {
		replacement = "\u0d86"
	}
	typo := string(codedRunes[:3]) + replacement + string(codedRunes[4:])
	fixed, status, err := encoding.CorrectCheck(typo)
	if err != nil {
		return 0, err
	}
	fmt.Println("with typo  :", typo)
	fmt.Printf("corrected  : %s  [%s]  restored: %s\n", fixed, status, formatBool(fixed == coded))

	if _, err := encoding.WithCheck("\u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca"); err != nil {
		fmt.Printf("outside alphabet (expected): %s\n", err.Error())
	}

	fmt.Println("\n== rsa (public key) ==")
	public, private, err := rsa.GenerateKeypair(2048, false)
	if err != nil {
		return 0, err
	}
	rfp, err := rsa.KeyFingerprint(public)
	if err != nil {
		return 0, err
	}
	fmt.Println("fingerprint:", rfp)
	rsaToken, err := rsa.EncryptPK("\u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca", public)
	if err != nil {
		return 0, err
	}
	rsaPlain, err := rsa.DecryptPKString(rsaToken, private)
	if err != nil {
		return 0, err
	}
	fmt.Println("pk decrypt :", rsaPlain)
	signature, err := rsa.Sign("pay 100", private)
	if err != nil {
		return 0, err
	}
	sigOK := rsa.Verify("pay 100", signature, public)
	sigForged := rsa.Verify("pay 900", signature, public)
	fmt.Println("sig verify :", formatBool(sigOK), "| forged:", formatBool(sigForged))
	demoPw, err := kdf.GeneratePassphrase(128, 3)
	if err != nil {
		return 0, err
	}
	sealed, err := rsa.ExportPrivate(private, &demoPw)
	if err != nil {
		return 0, err
	}
	restored, err := rsa.ImportPrivate(sealed, &demoPw)
	if err != nil {
		return 0, err
	}
	fmt.Println("key export :", formatBool(restored.D.Cmp(private.D) == 0))

	fmt.Println("\nAll functions OK \u2714")
	return 0, nil
}
