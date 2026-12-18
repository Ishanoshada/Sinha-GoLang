package main

import (
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
)

func inputSpecs() []optionSpec {
	return []optionSpec{
		valueSpec("file", "-f", "--file"),
		boolSpec("text", "--text"),
	}
}

func credentialSpecs(allowWeak bool) []optionSpec {
	specs := []optionSpec{
		valueSpec("password", "-p", "--password"),
		valueSpec("password_env", "--password-env"),
		boolSpec("prompt_password", "--prompt-password"),
		valueSpec("key", "-k", "--key"),
		valueSpec("key_file", "--key-file"),
		valueSpec("logn", "--logn"),
		valueSpec("passes", "--passes"),
		boolSpec("unsafe_low_cost", "--unsafe-low-cost"),
	}
	if allowWeak {
		specs = append(specs, boolSpec("allow_weak", "--allow-weak"))
	}
	return specs
}

func positional(p *parsedArgs, index int) *string {
	if index < len(p.pos) {
		v := p.pos[index]
		return &v
	}
	return nil
}

func fileArg(p *parsedArgs) *string {
	if v, ok := p.raw("file"); ok {
		return &v
	}
	return nil
}

func outArg(p *parsedArgs) *string {
	if v, ok := p.raw("out"); ok {
		return &v
	}
	return nil
}

func truePtr() *bool  { v := true; return &v }
func falsePtr() *bool { v := false; return &v }

const keygenHelp = `usage: sinha keygen [-h] [--group GROUP]

Generate a 256-bit Sinhala key
`

func cmdKeygen(args []string) (int, error) {
	p, done, err := parseCommand(args, []optionSpec{valueSpec("group", "--group")}, keygenHelp)
	if err != nil || done {
		return 0, err
	}
	group, err := p.intVal("group", 11)
	if err != nil {
		return 0, err
	}
	key, err := encoding.GenerateKey(group)
	if err != nil {
		return 0, err
	}
	fmt.Println(key)
	return 0, nil
}

const passphraseHelp = `usage: sinha passphrase [-h] [--bits BITS] [--per-word PER_WORD]

Generate a pronounceable passphrase
`

func cmdPassphrase(args []string) (int, error) {
	specs := []optionSpec{valueSpec("bits", "--bits"), valueSpec("per_word", "--per-word")}
	p, done, err := parseCommand(args, specs, passphraseHelp)
	if err != nil || done {
		return 0, err
	}
	bits, err := p.intVal("bits", 128)
	if err != nil {
		return 0, err
	}
	perWord, err := p.intVal("per_word", 3)
	if err != nil {
		return 0, err
	}
	text, err := kdf.GeneratePassphrase(bits, perWord)
	if err != nil {
		return 0, err
	}
	fmt.Println(text)
	return 0, nil
}

const encryptHelp = `usage: sinha encrypt [-h] [-f FILE] [--text] [-o OUT] [--group GROUP] [--allow-weak] [-p PASSWORD] [--password-env VAR] [--prompt-password] [-k KEY] [--key-file KEY_FILE] [--logn LOGN] [--passes PASSES] [--unsafe-low-cost] [text]

Encrypt text or file into Sinhala ciphertext
`

func cmdEncrypt(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs,
		valueSpec("out", "-o", "--out"),
		valueSpec("group", "--group"),
	)
	specs = append(specs, credentialSpecs(true)...)
	p, done, err := parseCommand(args, specs, encryptHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	text := positional(p, 0)
	file := fileArg(p)
	filePresent := p.has("file")
	fileValue := p.str("file", "")
	data, err := readInput(text, file, filePresent && fileValue != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	password, err := resolvePassword(p)
	if err != nil {
		return 0, err
	}
	key, err := resolveCipherKey(p)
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
	group, err := p.intVal("group", 8)
	if err != nil {
		return 0, err
	}
	token, err := cipher.Encrypt(data, cipher.Config{
		Password: password, Key: key, Logn: logn, Passes: passes, Group: group,
		AllowWeak: p.boolean("allow_weak"), UnsafeLowCost: p.boolean("unsafe_low_cost"),
	})
	if err != nil {
		return 0, err
	}
	if err := writeOutput(token, outArg(p)); err != nil {
		return 0, err
	}
	return 0, nil
}

const decryptHelp = `usage: sinha decrypt [-h] [-f FILE] [--text] [-o OUT] [--bytes] [-p PASSWORD] [--password-env VAR] [--prompt-password] [-k KEY] [--key-file KEY_FILE] [--logn LOGN] [--passes PASSES] [--unsafe-low-cost] [text]

Decrypt and verify Sinhala ciphertext
`

func cmdDecrypt(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs,
		valueSpec("out", "-o", "--out"),
		boolSpec("bytes", "--bytes"),
	)
	specs = append(specs, credentialSpecs(false)...)
	p, done, err := parseCommand(args, specs, decryptHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	data, err := readInput(positional(p, 0), fileArg(p), false, p.boolean("text"), falsePtr())
	if err != nil {
		return 0, err
	}
	token, ok := data.(string)
	if !ok {
		return 0, fmt.Errorf("ciphertext must be text")
	}
	password, err := resolvePassword(p)
	if err != nil {
		return 0, err
	}
	key, err := resolveCipherKey(p)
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
	cfg := cipher.Config{
		Password: password, Key: key, Logn: logn, Passes: passes,
		UnsafeLowCost: p.boolean("unsafe_low_cost"),
	}
	var output any
	if p.boolean("bytes") {
		plain, err := cipher.Decrypt(token, cfg)
		if err != nil {
			return 0, err
		}
		output = plain
	} else {
		plain, err := cipher.DecryptString(token, cfg)
		if err != nil {
			return 0, err
		}
		output = plain
	}
	if err := writeOutput(output, outArg(p)); err != nil {
		return 0, err
	}
	return 0, nil
}

func hashSpecs(withGroup bool) []optionSpec {
	specs := []optionSpec{
		valueSpec("letters", "--letters"),
		boolSpec("no_normalize", "--no-normalize"),
	}
	if withGroup {
		specs = append(specs, valueSpec("group", "--group"))
	}
	return specs
}

const hashHelp = `usage: sinha hash [-h] [-f FILE] [--text] [--letters LETTERS] [--group GROUP] [--no-normalize] [text]

Compute sponge hash in Sinhala letters
`

func cmdHash(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs, hashSpecs(true)...)
	p, done, err := parseCommand(args, specs, hashHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 0), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	letters, err := p.intVal("letters", 43)
	if err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 0)
	if err != nil {
		return 0, err
	}
	out, err := hashing.Hash(data, letters, group, !p.boolean("no_normalize"))
	if err != nil {
		return 0, err
	}
	fmt.Println(out)
	return 0, nil
}

const hashFileHelp = `usage: sinha hash-file [-h] [--letters LETTERS] [--group GROUP] [--no-normalize] file

Compute sponge hash of a file (fails if missing)
`

func cmdHashFile(args []string) (int, error) {
	specs := hashSpecs(true)
	p, done, err := parseCommand(args, specs, hashFileHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 1, "file"); err != nil {
		return 0, err
	}
	path := p.pos[0]
	data, err := readInput(nil, &path, true, false, nil)
	if err != nil {
		return 0, err
	}
	letters, err := p.intVal("letters", 43)
	if err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 0)
	if err != nil {
		return 0, err
	}
	out, err := hashing.Hash(data, letters, group, !p.boolean("no_normalize"))
	if err != nil {
		return 0, err
	}
	fmt.Println(out)
	return 0, nil
}

const hashVerifyHelp = `usage: sinha hash-verify [-h] [--letters LETTERS] [--no-normalize] [-f FILE] [--text] expected_hash [text]

Verify text or file against an expected Sinhala hash
`

func cmdHashVerify(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs, hashSpecs(false)...)
	p, done, err := parseCommand(args, specs, hashVerifyHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 2, "expected_hash"); err != nil {
		return 0, err
	}
	expected := p.pos[0]
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 1), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	clean := strings.Join(strings.Fields(expected), "")
	letters := 43
	if len(clean) > 0 {
		letters = utf8.RuneCountInString(clean)
	}
	if p.has("letters") {
		letters, err = p.intVal("letters", letters)
		if err != nil {
			return 0, err
		}
	}
	computed, err := hashing.Hash(data, letters, 0, !p.boolean("no_normalize"))
	if err != nil {
		return 0, err
	}
	ok := clean != "" && core.ConstantTimeEqualStrings(computed, clean)
	fmt.Println(formatBool(ok))
	if !ok {
		return 1, nil
	}
	return 0, nil
}

const fingerprintHelp = `usage: sinha fingerprint [-h] [-f FILE] [--text] [--letters LETTERS] [text]

Compute 8-letter human-comparable fingerprint
`

func cmdFingerprint(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs, valueSpec("letters", "--letters"))
	p, done, err := parseCommand(args, specs, fingerprintHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 1); err != nil {
		return 0, err
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 0), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	letters, err := p.intVal("letters", 8)
	if err != nil {
		return 0, err
	}
	out, err := hashing.Fingerprint(data, letters)
	if err != nil {
		return 0, err
	}
	fmt.Println(out)
	return 0, nil
}

const macHelp = `usage: sinha mac [-h] [-f FILE] [--text] [--letters LETTERS] key [text]

Compute keyed MAC tag
`

func cmdMAC(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs, valueSpec("letters", "--letters"))
	p, done, err := parseCommand(args, specs, macHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 2, "key"); err != nil {
		return 0, err
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 1), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	letters, err := p.intVal("letters", 22)
	if err != nil {
		return 0, err
	}
	out, err := hashing.MAC(p.pos[0], data, letters)
	if err != nil {
		return 0, err
	}
	fmt.Println(out)
	return 0, nil
}

const macVerifyHelp = `usage: sinha mac-verify [-h] [-f FILE] [--text] [--letters LETTERS] key tag [text]

Verify keyed MAC tag
`

func cmdMACVerify(args []string) (int, error) {
	specs := inputSpecs()
	specs = append(specs, valueSpec("letters", "--letters"))
	p, done, err := parseCommand(args, specs, macVerifyHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 2, 3, "key", "tag"); err != nil {
		return 0, err
	}
	file := fileArg(p)
	filePresent := p.has("file")
	data, err := readInput(positional(p, 2), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
	if err != nil {
		return 0, err
	}
	letters, err := p.intVal("letters", 22)
	if err != nil {
		return 0, err
	}
	ok, err := hashing.MACVerify(p.pos[0], data, p.pos[1], letters)
	if err != nil {
		return 0, err
	}
	fmt.Println(formatBool(ok))
	if !ok {
		return 1, nil
	}
	return 0, nil
}

const rollHelp = `usage: sinha roll [-h] [--seed SEED] {hash,bucket,find} ...

Non-cryptographic rolling hash utilities
`

func cmdRoll(args []string) (int, error) {
	specs := []optionSpec{
		valueSpec("seed", "--seed"),
		valueSpec("file", "-f", "--file"),
		boolSpec("text", "--text"),
		valueSpec("buckets", "--buckets"),
	}
	p, done, err := parseCommand(args, specs, rollHelp)
	if err != nil || done {
		return 0, err
	}
	if len(p.pos) == 0 {
		return 0, usageErrorf("the following arguments are required: roll_cmd")
	}
	sub := p.pos[0]
	var seed any
	if v, ok := p.raw("seed"); ok {
		seed = v
	}
	roller, err := hashing.NewSinhaRoll(seed, true)
	if err != nil {
		return 0, err
	}
	switch sub {
	case "hash", "bucket":
		subArgs := &parsedArgs{pos: p.pos[1:], values: p.values, present: p.present, boolFlags: p.boolFlags}
		if err := checkPositionals(subArgs, 0, 1); err != nil {
			return 0, err
		}
		if sub == "bucket" && !p.has("buckets") {
			return 0, usageErrorf("the following arguments are required: --buckets")
		}
		var buckets int
		if sub == "bucket" {
			buckets, err = p.intVal("buckets", 0)
			if err != nil {
				return 0, err
			}
		}
		file := fileArg(p)
		filePresent := p.has("file")
		data, err := readInput(positional(subArgs, 0), file, filePresent && p.str("file", "") != "", p.boolean("text"), truePtr())
		if err != nil {
			return 0, err
		}
		if sub == "hash" {
			h, err := roller.Hash(data)
			if err != nil {
				return 0, err
			}
			fmt.Println(h)
			return 0, nil
		}
		bucket, err := roller.Bucket(data, buckets)
		if err != nil {
			return 0, err
		}
		fmt.Println(bucket)
		return 0, nil
	case "find":
		if len(p.pos) != 3 {
			return 0, usageErrorf("roll find requires text and pattern")
		}
		hits := roller.FindAll(p.pos[1], p.pos[2])
		parts := make([]string, len(hits))
		for i, v := range hits {
			parts[i] = fmt.Sprintf("%d", v)
		}
		fmt.Printf("[%s]\n", strings.Join(parts, ", "))
		return 0, nil
	default:
		return 0, usageErrorf("argument roll_cmd: invalid choice: %q", sub)
	}
}

const checkHelp = `usage: sinha check {encode,verify,correct} ...

GF(2^6) Sinhala-alphabet error check/correction
`

func cmdCheck(args []string) (int, error) {
	p, done, err := parseCommand(args, []optionSpec{}, checkHelp)
	if err != nil || done {
		return 0, err
	}
	if len(p.pos) < 1 {
		return 0, usageErrorf("the following arguments are required: check_cmd")
	}
	sub := p.pos[0]
	if len(p.pos) != 2 {
		return 0, usageErrorf("check %s requires exactly one text argument", sub)
	}
	text := p.pos[1]
	switch sub {
	case "encode":
		out, err := encoding.WithCheck(text)
		if err != nil {
			return 0, err
		}
		fmt.Println(out)
		return 0, nil
	case "verify":
		ok, err := encoding.VerifyCheck(text)
		if err != nil {
			return 0, err
		}
		fmt.Println(formatBool(ok))
		if !ok {
			return 1, nil
		}
		return 0, nil
	case "correct":
		fixed, status, err := encoding.CorrectCheck(text)
		if err != nil {
			return 0, err
		}
		fmt.Printf("%s [%s]\n", fixed, status)
		if status == "uncorrectable" {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, usageErrorf("argument check_cmd: invalid choice: %q", sub)
	}
}

const passwordHelp = `usage: sinha password check [-h] password

Estimate password entropy and crack time
`

func cmdPassword(args []string) (int, error) {
	p, done, err := parseCommand(args, []optionSpec{}, passwordHelp)
	if err != nil || done {
		return 0, err
	}
	if len(p.pos) != 2 || p.pos[0] != "check" {
		if len(p.pos) == 0 {
			return 0, usageErrorf("the following arguments are required: pw_cmd")
		}
		if p.pos[0] != "check" {
			return 0, usageErrorf("argument pw_cmd: invalid choice: %q", p.pos[0])
		}
		return 0, usageErrorf("the following arguments are required: password")
	}
	password := p.pos[1]
	bits := kdf.EstimateEntropy(password)
	offline := kdf.CrackTime(bits, 1e10)
	online := kdf.CrackTime(bits, 100)
	fmt.Printf("entropy: %.1f bits | offline(1e10/s): %s | online(100/s): %s\n", bits, offline, online)
	return 0, nil
}

const kdfHelp = `usage: sinha kdf {calibrate,derive} ...

Memory-hard KDF utilities
`

func cmdKDF(args []string) (int, error) {
	specs := []optionSpec{
		valueSpec("seconds", "--seconds"),
		valueSpec("logn", "--logn"),
		valueSpec("passes", "--passes"),
	}
	p, done, err := parseCommand(args, specs, kdfHelp)
	if err != nil || done {
		return 0, err
	}
	if len(p.pos) < 1 {
		return 0, usageErrorf("the following arguments are required: kdf_cmd")
	}
	switch p.pos[0] {
	case "calibrate":
		seconds, err := p.floatVal("seconds", 2.0)
		if err != nil {
			return 0, err
		}
		logn, passes := kdf.Calibrate(seconds)
		fmt.Printf("logn=%d passes=%d\n", logn, passes)
		return 0, nil
	case "derive":
		if len(p.pos) != 3 {
			return 0, usageErrorf("kdf derive requires password and salt")
		}
		logn, err := p.intVal("logn", 10)
		if err != nil {
			return 0, err
		}
		passes, err := p.intVal("passes", 1)
		if err != nil {
			return 0, err
		}
		key, err := kdf.DeriveKey([]byte(p.pos[1]), []byte(p.pos[2]), logn, passes)
		if err != nil {
			return 0, err
		}
		fmt.Println(hex.EncodeToString(key))
		return 0, nil
	default:
		return 0, usageErrorf("argument kdf_cmd: invalid choice: %q", p.pos[0])
	}
}
