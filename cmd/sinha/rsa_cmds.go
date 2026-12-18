package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
	"github.com/Ishanoshada/Sinha-GoLang/rsa"
)

const rsaHelp = `usage: sinha rsa {keygen,fingerprint,encrypt,decrypt,sign,verify} ...

Public-key encryption and signatures (RSA-OAEP / RSA-PSS)
`

func rsaPasswordSpecs() []optionSpec {
	return []optionSpec{
		valueSpec("password", "-p", "--password"),
		valueSpec("password_env", "--password-env"),
		boolSpec("prompt_password", "--prompt-password"),
		valueSpec("kdf", "--kdf"),
		valueSpec("scrypt_logn", "--scrypt-logn"),
		valueSpec("logn", "--logn"),
		valueSpec("passes", "--passes"),
		boolSpec("unsafe_low_cost", "--unsafe-low-cost"),
	}
}

func cmdRSA(args []string) (int, error) {
	if len(args) == 0 {
		return 0, usageErrorf("the following arguments are required: rsa_cmd")
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Print(rsaHelp)
		return 0, nil
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "keygen":
		return cmdRSAKeygen(rest)
	case "fingerprint":
		return cmdRSAFingerprint(rest)
	case "encrypt":
		return cmdRSAEncrypt(rest)
	case "decrypt":
		return cmdRSADecrypt(rest)
	case "sign":
		return cmdRSASign(rest)
	case "verify":
		return cmdRSAVerify(rest)
	default:
		return 0, usageErrorf("argument rsa_cmd: invalid choice: %q", sub)
	}
}

const rsaKeygenHelp = `usage: sinha rsa keygen [-h] [--bits BITS] [--unsafe-small] --pub-out PUB_OUT --priv-out PRIV_OUT [--group GROUP] [--allow-weak] [--force] ...

Generate a key pair into two files
`

func cmdRSAKeygen(args []string) (int, error) {
	specs := []optionSpec{
		valueSpec("bits", "--bits"),
		boolSpec("unsafe_small", "--unsafe-small"),
		valueSpec("pub_out", "--pub-out"),
		valueSpec("priv_out", "--priv-out"),
		valueSpec("group", "--group"),
		boolSpec("allow_weak", "--allow-weak"),
		boolSpec("force", "--force"),
	}
	specs = append(specs, rsaPasswordSpecs()...)
	p, done, err := parseCommand(args, specs, rsaKeygenHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 0); err != nil {
		return 0, err
	}
	if !p.has("pub_out") || !p.has("priv_out") {
		var missing []string
		if !p.has("pub_out") {
			missing = append(missing, "--pub-out")
		}
		if !p.has("priv_out") {
			missing = append(missing, "--priv-out")
		}
		return 0, usageErrorf("the following arguments are required: %s", strings.Join(missing, ", "))
	}
	pubOut := p.str("pub_out", "")
	privOut := p.str("priv_out", "")
	if err := ensureWritable(pubOut, p.boolean("force")); err != nil {
		return 0, err
	}
	if err := ensureWritable(privOut, p.boolean("force")); err != nil {
		return 0, err
	}
	password, err := resolvePassword(p)
	if err != nil {
		return 0, err
	}
	if p.boolean("prompt_password") && !p.has("password") && p.str("password_env", "") == "" {
		confirm, err := promptLine("Confirm password: ")
		if err != nil {
			return 0, err
		}
		actual := ""
		if password != nil {
			actual = *password
		}
		if confirm != actual {
			return 0, fmt.Errorf("Passwords do not match")
		}
	}
	bits, err := p.intVal("bits", 2048)
	if err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 8)
	if err != nil {
		return 0, err
	}
	logn, err := p.intVal("logn", kdf.MinLogn)
	if err != nil {
		return 0, err
	}
	passes, err := p.intVal("passes", 1)
	if err != nil {
		return 0, err
	}
	scryptLogn, err := p.intVal("scrypt_logn", rsa.ScryptLogn)
	if err != nil {
		return 0, err
	}
	kdfName := p.str("kdf", "auto")
	if err := enumValue("kdf", kdfName, "auto", "scrypt", "sinha"); err != nil {
		return 0, err
	}
	public, private, err := rsa.GenerateKeypair(bits, p.boolean("unsafe_small"))
	if err != nil {
		return 0, err
	}
	pubText, err := rsa.ExportPublic(public, group)
	if err != nil {
		return 0, err
	}
	if password != nil && (kdfName == "sinha" || !rsa.ScryptAvailable) {
		fmt.Fprintf(os.Stderr,
			"sealing private key with Sinha ROMix (logn=%d, passes=%d); pure-Go, this can take a while (use --kdf scrypt for speed)...\n",
			logn, passes)
	}
	cfg := rsa.ExportPrivateConfig{
		Group: group, KDF: kdfName, ScryptLogn: scryptLogn, Logn: logn, Passes: passes,
		AllowWeak: p.boolean("allow_weak"), UnsafeLowCost: p.boolean("unsafe_low_cost"),
	}
	privText, err := rsa.ExportPrivate(private, password, cfg)
	if err != nil {
		return 0, err
	}
	force := p.boolean("force")
	if err := writeKeyFile(pubOut, pubText, false, force); err != nil {
		return 0, err
	}
	if err := writeKeyFile(privOut, privText, true, force); err != nil {
		return 0, err
	}
	if password == nil {
		fmt.Fprintln(os.Stderr, "warning: private key stored UNENCRYPTED (use -p / --prompt-password)")
	}
	fmt.Printf("public key  -> %s\n", pubOut)
	fmt.Printf("private key -> %s\n", privOut)
	fp, err := rsa.KeyFingerprint(public)
	if err != nil {
		return 0, err
	}
	fmt.Printf("fingerprint : %s\n", fp)
	return 0, nil
}

const rsaFingerprintHelp = `usage: sinha rsa fingerprint [-h] --pub PUB [--letters LETTERS] [--group GROUP]

Fingerprint of a public key
`

func cmdRSAFingerprint(args []string) (int, error) {
	specs := []optionSpec{
		valueSpec("pub", "--pub"),
		valueSpec("letters", "--letters"),
		valueSpec("group", "--group"),
	}
	p, done, err := parseCommand(args, specs, rsaFingerprintHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 0); err != nil {
		return 0, err
	}
	if !p.has("pub") {
		return 0, usageErrorf("the following arguments are required: --pub")
	}
	pubText, err := loadTextArg(stringPtr(p.str("pub", "")), "pub")
	if err != nil {
		return 0, err
	}
	public, err := rsa.ImportPublic(pubText)
	if err != nil {
		return 0, err
	}
	letters, err := p.intVal("letters", 16)
	if err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 4)
	if err != nil {
		return 0, err
	}
	fp, err := rsa.KeyFingerprint(public, letters, group)
	if err != nil {
		return 0, err
	}
	fmt.Println(fp)
	return 0, nil
}

const rsaEncryptHelp = `usage: sinha rsa encrypt [-h] --pub PUB [-f FILE] [--text] [-o OUT] [--group GROUP] [text]

Encrypt to a public key
`

func cmdRSAEncrypt(args []string) (int, error) {
	specs := []optionSpec{valueSpec("pub", "--pub"), valueSpec("out", "-o", "--out"), valueSpec("group", "--group")}
	specs = append(specs, inputSpecs()...)
	p, done, err := parseCommand(args, specs, rsaEncryptHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	if !p.has("pub") {
		return 0, usageErrorf("the following arguments are required: --pub")
	}
	pubText, err := loadTextArg(stringPtr(p.str("pub", "")), "pub")
	if err != nil {
		return 0, err
	}
	public, err := rsa.ImportPublic(pubText)
	if err != nil {
		return 0, err
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 0), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 8)
	if err != nil {
		return 0, err
	}
	token, err := rsa.EncryptPK(data, public, group)
	if err != nil {
		return 0, err
	}
	if err := writeOutput(token, outArg(p)); err != nil {
		return 0, err
	}
	return 0, nil
}

func loadPrivateFromArgs(p *parsedArgs) (*rsa.PrivateKey, error) {
	if !p.has("priv") {
		return nil, usageErrorf("the following arguments are required: --priv")
	}
	text, err := loadTextArg(stringPtr(p.str("priv", "")), "priv")
	if err != nil {
		return nil, err
	}
	password, err := resolvePassword(p)
	if err != nil {
		return nil, err
	}
	logn, err := p.intVal("logn", kdf.MinLogn)
	if err != nil {
		return nil, err
	}
	passes, err := p.intVal("passes", 1)
	if err != nil {
		return nil, err
	}
	kdfName := p.str("kdf", "auto")
	if err := enumValue("kdf", kdfName, "auto", "scrypt", "sinha"); err != nil {
		return nil, err
	}
	return rsa.ImportPrivate(text, password, rsa.ImportPrivateConfig{
		KDF: kdfName, Logn: logn, Passes: passes, UnsafeLowCost: p.boolean("unsafe_low_cost"),
	})
}

const rsaDecryptHelp = `usage: sinha rsa decrypt [-h] --priv PRIV [-f FILE] [--text] [-o OUT] [--bytes] ...

Decrypt with a private key
`

func cmdRSADecrypt(args []string) (int, error) {
	specs := []optionSpec{valueSpec("priv", "--priv"), valueSpec("out", "-o", "--out"), boolSpec("bytes", "--bytes")}
	specs = append(specs, inputSpecs()...)
	specs = append(specs, rsaPasswordSpecs()...)
	p, done, err := parseCommand(args, specs, rsaDecryptHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	if !p.has("priv") {
		return 0, usageErrorf("the following arguments are required: --priv")
	}
	data, err := readInput(positional(p, 0), fileArg(p), false, p.boolean("text"), falsePtr())
	if err != nil {
		return 0, err
	}
	token, ok := data.(string)
	if !ok {
		return 0, fmt.Errorf("ciphertext must be text")
	}
	private, err := loadPrivateFromArgs(p)
	if err != nil {
		return 0, err
	}
	plain, err := rsa.DecryptPK(token, private)
	if err != nil {
		return 0, err
	}
	var output any
	if p.boolean("bytes") {
		output = plain
	} else {
		text, err := core.DecodeUTF8Strict(plain)
		if err != nil {
			return 0, err
		}
		output = text
	}
	if err := writeOutput(output, outArg(p)); err != nil {
		return 0, err
	}
	return 0, nil
}

const rsaSignHelp = `usage: sinha rsa sign [-h] --priv PRIV [-f FILE] [--text] [-o OUT] [--group GROUP] ...

Sign text or a file with a private key
`

func cmdRSASign(args []string) (int, error) {
	specs := []optionSpec{valueSpec("priv", "--priv"), valueSpec("out", "-o", "--out"), valueSpec("group", "--group")}
	specs = append(specs, inputSpecs()...)
	specs = append(specs, rsaPasswordSpecs()...)
	p, done, err := parseCommand(args, specs, rsaSignHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	if !p.has("priv") {
		return 0, usageErrorf("the following arguments are required: --priv")
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 0), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	private, err := loadPrivateFromArgs(p)
	if err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 8)
	if err != nil {
		return 0, err
	}
	sig, err := rsa.Sign(data, private, group)
	if err != nil {
		return 0, err
	}
	if err := writeOutput(sig, outArg(p)); err != nil {
		return 0, err
	}
	return 0, nil
}

const rsaVerifyHelp = `usage: sinha rsa verify [-h] --pub PUB --sig SIG [-f FILE] [--text] [text]

Verify a signature (exit 0 if valid, 1 if not)
`

func cmdRSAVerify(args []string) (int, error) {
	specs := []optionSpec{valueSpec("pub", "--pub"), valueSpec("sig", "--sig")}
	specs = append(specs, inputSpecs()...)
	p, done, err := parseCommand(args, specs, rsaVerifyHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	var missing []string
	if !p.has("pub") {
		missing = append(missing, "--pub")
	}
	if !p.has("sig") {
		missing = append(missing, "--sig")
	}
	if len(missing) > 0 {
		return 0, usageErrorf("the following arguments are required: %s", strings.Join(missing, ", "))
	}
	pubText, err := loadTextArg(stringPtr(p.str("pub", "")), "pub")
	if err != nil {
		return 0, err
	}
	public, err := rsa.ImportPublic(pubText)
	if err != nil {
		return 0, err
	}
	sig, err := loadTextArg(stringPtr(p.str("sig", "")), "sig")
	if err != nil {
		return 0, err
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 0), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	ok := rsa.Verify(data, sig, public)
	fmt.Println(formatBool(ok))
	if !ok {
		return 1, nil
	}
	return 0, nil
}
