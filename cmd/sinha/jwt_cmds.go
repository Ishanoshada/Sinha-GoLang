package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/jwt"
)

const jwtHelp = `usage: sinha jwt {keygen,keyinfo,encode,sign,encrypt,decode,verify,decrypt,inspect,rekey,recode,pair} ...

Sinhala-JWT: signed / encrypted tokens (MAC + AEAD)
`

func addKeyOpts(specs []optionSpec, flag string, withStdin bool) []optionSpec {
	prefix := strings.ReplaceAll(flag, "-", "_")
	if flag == "key" {
		prefix = "key"
	}
	specs = append(specs,
		valueSpec(prefix+"_file", "--"+flag+"-file"),
		valueSpec(prefix+"_env", "--"+flag+"-env"),
	)
	if flag == "key" {
		if withStdin {
			specs = append(specs, boolSpec("key_stdin", "--key-stdin"))
		}
		specs = append(specs, valueSpec("key", "--key", "-k"))
	} else {
		specs = append(specs, valueSpec(prefix, "--"+flag))
	}
	return specs
}

func jwtWarn(msg string) {
	fmt.Fprintf(os.Stderr, "warning: %s\n", msg)
}

func readKeyFile(path string) (string, error) {
	if strings.ContainsRune(path, '\x00') {
		return "", &jwt.JWTError{Msg: "invalid key file path"}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err == nil {
			if info.Mode().Perm()&0o077 != 0 {
				jwtWarn(fmt.Sprintf("key file %s is accessible by other users; run: chmod 600 %s", path, path))
			}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// resolveJWTKey mirrors sinha.jwt.cli._resolve_key. prefix is "", "enc_",
// "old_" or "new_".
func resolveJWTKey(p *parsedArgs, prefix string, quiet bool) (*jwt.SinhaKey, error) {
	text := ""
	keyFile := p.str(prefix+"key_file", "")
	keyEnv := p.str(prefix+"key_env", "")
	switch {
	case keyFile != "":
		v, err := readKeyFile(keyFile)
		if err != nil {
			return nil, err
		}
		text = v
	case keyEnv != "":
		v, ok := os.LookupEnv(keyEnv)
		if !ok {
			return nil, &jwt.JWTError{Msg: fmt.Sprintf("environment variable %s is not set", jwt.PyRepr(keyEnv))}
		}
		text = v
	case prefix == "" && p.boolean("key_stdin"):
		line, err := readLineRawStdin()
		if err != nil {
			return nil, err
		}
		text = strings.TrimSpace(line)
	default:
		var inline string
		if prefix == "" {
			inline = p.str("key", "")
		} else {
			inline = p.str(prefix, "")
		}
		if inline != "" {
			text = inline
			if !quiet {
				jwtWarn("-k/--key exposes the key in the process list and shell history; prefer --key-file")
			}
		} else if prefix == "" {
			text = os.Getenv("SINHA_JWT_KEY")
		}
	}
	if text == "" {
		label := ""
		if prefix != "" {
			label = strings.TrimSuffix(prefix, "_") + " "
		}
		return nil, &jwt.JWTError{Msg: fmt.Sprintf(
			"no %skey given: use --key-file, --key-env, --key-stdin (or SINHA_JWT_KEY)", label,
		)}
	}
	return jwt.FromSinhaKeyText(text, nil)
}

func parseClaimsFromArgs(p *parsedArgs) (*jwt.Object, error) {
	var raw string
	if cf := p.str("claims_file", ""); cf != "" {
		data, err := os.ReadFile(cf)
		if err != nil {
			return nil, err
		}
		raw = string(data)
	} else if p.str("claims", "") == "-" {
		data, err := readAllStdin()
		if err != nil {
			return nil, err
		}
		text, err := coreDecodeUTF8(data)
		if err != nil {
			return nil, err
		}
		raw = text
	} else {
		raw = p.str("claims", "")
		if raw == "" {
			raw = "{}"
		}
	}
	value, err := jwt.ParseJSON([]byte(raw))
	if err != nil {
		return nil, &jwt.JWTError{Msg: fmt.Sprintf("claims are not valid JSON: %s", err.Error())}
	}
	obj, ok := value.(*jwt.Object)
	if !ok {
		return nil, &jwt.JWTError{Msg: "claims must be a JSON object"}
	}
	return obj, nil
}

func coreDecodeUTF8(data []byte) (string, error) {
	if !utf8Valid(data) {
		return "", fmt.Errorf("'utf-8' codec can't decode bytes")
	}
	return string(data), nil
}

func tokenArgFromString(token string) (string, error) {
	if token == "-" {
		line, err := readLineRawStdin()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
	return token, nil
}

func cmdJWT(args []string) (int, error) {
	if len(args) == 0 {
		return 0, usageErrorf("the following arguments are required: COMMAND")
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Print(jwtHelp)
		return 0, nil
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "keygen":
		return cmdJWTKeygen(rest)
	case "keyinfo":
		return cmdJWTKeyinfo(rest)
	case "encode":
		return cmdJWTEncode(rest, "")
	case "sign":
		return cmdJWTEncode(rest, "sign")
	case "encrypt":
		return cmdJWTEncode(rest, "encrypt")
	case "decode":
		return cmdJWTDecode(rest, nil)
	case "verify":
		return cmdJWTDecode(rest, []string{"signed"})
	case "decrypt":
		return cmdJWTDecode(rest, []string{"encrypted", "nested"})
	case "inspect":
		return cmdJWTInspect(rest)
	case "rekey":
		return cmdJWTRekey(rest)
	case "recode":
		return cmdJWTRecode(rest)
	case "pair":
		return cmdJWTPair(rest)
	default:
		return 0, usageErrorf("argument jwt_cmd: invalid choice: %q", sub)
	}
}

const jwtKeygenHelp = `usage: sinha jwt keygen [-h] [--group GROUP] [--out OUT]

Generate a Sinha key for JWTs
`

func cmdJWTKeygen(args []string) (int, error) {
	specs := []optionSpec{valueSpec("group", "--group"), valueSpec("out", "--out")}
	p, done, err := parseCommand(args, specs, jwtKeygenHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 0); err != nil {
		return 0, err
	}
	group, err := p.intVal("group", 11)
	if err != nil {
		return 0, err
	}
	text, err := encoding.GenerateKey(group)
	if err != nil {
		return 0, err
	}
	if out := p.str("out", ""); out != "" {
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return 0, err
		}
		if _, err := f.WriteString(text + "\n"); err != nil {
			_ = f.Close()
			return 0, err
		}
		if err := f.Close(); err != nil {
			return 0, err
		}
		key, err := jwt.FromSinhaKeyText(text, nil)
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(os.Stderr, "key written to %s (mode 0600); fingerprint %s\n", out, key.Fingerprint())
		return 0, nil
	}
	fmt.Println(text)
	return 0, nil
}

const jwtKeyinfoHelp = `usage: sinha jwt keyinfo [-h] [--key-file KEY_FILE] [--key-env VAR] [--key-stdin] [-k KEY]

Show the public fingerprint of a key
`

func cmdJWTKeyinfo(args []string) (int, error) {
	specs := addKeyOpts(nil, "key", true)
	p, done, err := parseCommand(args, specs, jwtKeyinfoHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 0); err != nil {
		return 0, err
	}
	key, err := resolveJWTKey(p, "", false)
	if err != nil {
		return 0, err
	}
	info := jwt.NewObject().
		Set("fingerprint", key.Fingerprint()).
		Set("bits", 256).
		Set("note", "fingerprint is safe to share; the key is not")
	if err := dumpStdout(info); err != nil {
		return 0, err
	}
	return 0, nil
}

func jwtClaimSpecs() []optionSpec {
	return []optionSpec{
		valueSpec("claims", "--claims"),
		valueSpec("claims_file", "--claims-file"),
		valueSpec("mode", "--mode"),
		valueSpec("exp", "--exp"),
		boolSpec("no_exp", "--no-exp"),
		valueSpec("nbf", "--nbf"),
		valueSpec("iss", "--iss"),
		valueSpec("aud", "--aud"),
		valueSpec("sub", "--sub"),
		boolSpec("jti", "--jti"),
		valueSpec("alg", "--alg"),
		boolSpec("ascii", "--ascii"),
	}
}

const jwtEncodeHelp = `usage: sinha jwt encode [-h] [--claims CLAIMS] [--claims-file CLAIMS_FILE] [--mode {sign,encrypt,nested}] [--exp EXP] [--no-exp] [--nbf NBF] [--iss ISS] [--aud AUD] [--sub SUB] [--jti] [--alg {SMAC144,SMAC240}] [--ascii] [key options] [enc-key options]

Issue a token (any mode)
`

func cmdJWTEncode(args []string, forcedMode string) (int, error) {
	specs := jwtClaimSpecs()
	specs = addKeyOpts(specs, "key", true)
	specs = addKeyOpts(specs, "enc-key", false)
	p, done, err := parseCommand(args, specs, jwtEncodeHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 0); err != nil {
		return 0, err
	}
	mode := p.str("mode", "sign")
	if err := enumValue("mode", mode, "sign", "encrypt", "nested"); err != nil {
		return 0, err
	}
	if forcedMode != "" {
		mode = forcedMode
	}
	alg := p.str("alg", "SMAC144")
	if err := enumValue("alg", alg, "SMAC144", "SMAC240"); err != nil {
		return 0, err
	}
	key, err := resolveJWTKey(p, "", false)
	if err != nil {
		return 0, err
	}
	var encKey any
	if p.str("enc_key_file", "") != "" || p.str("enc_key_env", "") != "" || p.str("enc_key", "") != "" {
		k, err := resolveJWTKey(p, "enc_", false)
		if err != nil {
			return 0, err
		}
		encKey = k
	}
	claims, err := parseClaimsFromArgs(p)
	if err != nil {
		return 0, err
	}
	opts := jwt.EncodeOptions{
		Mode:          mode,
		EncryptionKey: encKey,
		Alg:           alg,
		Encoding:      "sinhala",
		JTI:           nil,
	}
	if p.boolean("ascii") {
		opts.Encoding = "b64"
	}
	if p.boolean("no_exp") {
		opts.ExpiresIn = jwt.NoExpiry
	} else {
		opts.ExpiresIn = p.str("exp", "1h")
	}
	if p.has("nbf") {
		opts.NotBefore = p.str("nbf", "")
	}
	if p.has("iss") {
		opts.Issuer = stringPtr(p.str("iss", ""))
	}
	if p.has("aud") {
		opts.Audience = p.str("aud", "")
	}
	if p.has("sub") {
		opts.Subject = stringPtr(p.str("sub", ""))
	}
	if p.boolean("jti") {
		opts.JTI = true
	}
	token, err := jwt.Encode(claims, key, opts)
	if err != nil {
		return 0, err
	}
	fmt.Println(token)
	return 0, nil
}

func jwtCheckSpecs() []optionSpec {
	specs := []optionSpec{
		valueSpec("iss", "--iss"),
		valueSpec("aud", "--aud"),
		valueSpec("sub", "--sub"),
		multiSpec("require", "--require"),
		valueSpec("max_age", "--max-age"),
		valueSpec("leeway", "--leeway"),
		boolSpec("allow_no_exp", "--allow-no-exp"),
		boolSpec("claims_only", "--claims-only"),
		boolSpec("quiet", "--quiet", "-q"),
	}
	specs = addKeyOpts(specs, "key", true)
	specs = addKeyOpts(specs, "enc-key", false)
	return specs
}

const jwtDecodeHelp = `usage: sinha jwt decode [-h] [--iss ISS] [--aud AUD] [--sub SUB] [--require CLAIM] [--max-age MAX_AGE] [--leeway LEEWAY] [--allow-no-exp] [--claims-only] [-q] [key options] [enc-key options] token

Verify/decrypt any token (exit 1 if invalid)
`

func cmdJWTDecode(args []string, forcedAccept []string) (int, error) {
	specs := jwtCheckSpecs()
	p, done, err := parseCommand(args, specs, jwtDecodeHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 1, "token"); err != nil {
		return 0, err
	}
	quiet := p.boolean("quiet")
	key, err := resolveJWTKey(p, "", quiet)
	if err != nil {
		return 0, err
	}
	var encKey any
	if p.str("enc_key_file", "") != "" || p.str("enc_key_env", "") != "" || p.str("enc_key", "") != "" {
		k, err := resolveJWTKey(p, "enc_", quiet)
		if err != nil {
			return 0, err
		}
		encKey = k
	}
	token, err := tokenArgFromString(p.pos[0])
	if err != nil {
		return 0, err
	}
	opts := jwt.DecodeOptions{
		EncryptionKey: encKey,
		Required:      p.multi["require"],
		RequireExp:    boolPtr(!p.boolean("allow_no_exp")),
		Leeway:        p.str("leeway", "0"),
	}
	if forcedAccept != nil {
		opts.Accept = forcedAccept
	} else {
		opts.Accept = []string{"signed", "encrypted", "nested"}
	}
	if p.has("iss") {
		opts.Issuer = p.str("iss", "")
	}
	if p.has("aud") {
		opts.Audience = p.str("aud", "")
	}
	if p.has("sub") {
		opts.Subject = stringPtr(p.str("sub", ""))
	}
	if p.has("max_age") {
		opts.MaxAge = p.str("max_age", "")
	}
	tok, err := jwt.DecodeComplete(token, key, opts)
	if err != nil {
		var je *jwt.JWTError
		if errors.As(err, &je) {
			if !quiet {
				fmt.Fprintf(os.Stderr, "INVALID: %s: %s\n", jwt.ErrorName(err), err.Error())
			}
			return 1, nil
		}
		return 0, err
	}
	if quiet {
		return 0, nil
	}
	var out any
	if p.boolean("claims_only") {
		out = tok.Claims
	} else {
		out = jwt.NewObject().Set("kind", tok.Kind).Set("header", tok.Header).Set("claims", tok.Claims)
	}
	if err := dumpStdout(out); err != nil {
		return 0, err
	}
	return 0, nil
}

const jwtInspectHelp = `usage: sinha jwt inspect [-h] token

Show header (and signed claims) WITHOUT verifying
`

func cmdJWTInspect(args []string) (int, error) {
	p, done, err := parseCommand(args, []optionSpec{}, jwtInspectHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 1, "token"); err != nil {
		return 0, err
	}
	token, err := tokenArgFromString(p.pos[0])
	if err != nil {
		return 0, err
	}
	info, err := jwt.InspectUnverified(token)
	if err != nil {
		return 0, err
	}
	if err := dumpStdout(info); err != nil {
		return 0, err
	}
	fmt.Fprintln(os.Stderr, "# UNVERIFIED - do not trust")
	return 0, nil
}

const jwtRecodeHelp = `usage: sinha jwt recode [-h] [--sinhala] token

Convert a token between Sinhala letters and ASCII (no key needed)
`

func cmdJWTRecode(args []string) (int, error) {
	specs := []optionSpec{boolSpec("sinhala", "--sinhala")}
	p, done, err := parseCommand(args, specs, jwtRecodeHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 1, "token"); err != nil {
		return 0, err
	}
	token, err := tokenArgFromString(p.pos[0])
	if err != nil {
		return 0, err
	}
	target := "b64"
	if p.boolean("sinhala") {
		target = "sinhala"
	}
	out, err := jwt.Recode(token, target)
	if err != nil {
		return 0, err
	}
	fmt.Println(out)
	return 0, nil
}

const jwtRekeyHelp = `usage: sinha jwt rekey [-h] [--ascii] [old-key options] [new-key options] token

Re-issue a valid token under a new key (key rotation)
`

func cmdJWTRekey(args []string) (int, error) {
	specs := []optionSpec{boolSpec("ascii", "--ascii")}
	specs = addKeyOpts(specs, "old-key", false)
	specs = addKeyOpts(specs, "new-key", false)
	p, done, err := parseCommand(args, specs, jwtRekeyHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 1, 1, "token"); err != nil {
		return 0, err
	}
	oldKey, err := resolveJWTKey(p, "old_", false)
	if err != nil {
		return 0, err
	}
	newKey, err := resolveJWTKey(p, "new_", false)
	if err != nil {
		return 0, err
	}
	token, err := tokenArgFromString(p.pos[0])
	if err != nil {
		return 0, err
	}
	tok, err := jwt.DecodeComplete(token, oldKey)
	if err != nil {
		return 0, err
	}
	mode := map[string]string{"signed": "sign", "encrypted": "encrypt", "nested": "nested"}[tok.Kind]
	encodingName := "sinhala"
	if p.boolean("ascii") {
		encodingName = "b64"
	}
	out, err := jwt.Encode(tok.Claims, newKey, jwt.EncodeOptions{
		Mode:      mode,
		ExpiresIn: jwt.NoExpiry,
		IssuedAt:  boolPtr(false),
		Encoding:  encodingName,
	})
	if err != nil {
		return 0, err
	}
	fmt.Println(out)
	return 0, nil
}

const jwtPairHelp = `usage: sinha jwt pair [-h] --sub SUB [--claims CLAIMS] [--claims-file CLAIMS_FILE] [--iss ISS] [--aud AUD] [--mode {sign,encrypt,nested}] [--access-ttl ACCESS_TTL] [--refresh-ttl REFRESH_TTL] [--ascii] [key options]

Issue an access + refresh token pair
`

func cmdJWTPair(args []string) (int, error) {
	specs := []optionSpec{
		valueSpec("sub", "--sub"),
		valueSpec("claims", "--claims"),
		valueSpec("claims_file", "--claims-file"),
		valueSpec("iss", "--iss"),
		valueSpec("aud", "--aud"),
		valueSpec("mode", "--mode"),
		valueSpec("access_ttl", "--access-ttl"),
		valueSpec("refresh_ttl", "--refresh-ttl"),
		boolSpec("ascii", "--ascii"),
	}
	specs = addKeyOpts(specs, "key", true)
	p, done, err := parseCommand(args, specs, jwtPairHelp)
	if err != nil || done {
		return 0, err
	}
	if err := checkPositionals(p, 0, 0); err != nil {
		return 0, err
	}
	if !p.has("sub") {
		return 0, usageErrorf("the following arguments are required: --sub")
	}
	mode := p.str("mode", "sign")
	if err := enumValue("mode", mode, "sign", "encrypt", "nested"); err != nil {
		return 0, err
	}
	key, err := resolveJWTKey(p, "", false)
	if err != nil {
		return 0, err
	}
	claims, err := parseClaimsFromArgs(p)
	if err != nil {
		return 0, err
	}
	opts := &jwt.JWTOptions{
		Mode:       mode,
		AccessTTL:  p.str("access_ttl", "15m"),
		RefreshTTL: p.str("refresh_ttl", "7d"),
		Encoding:   "sinhala",
	}
	if p.boolean("ascii") {
		opts.Encoding = "b64"
	}
	if p.has("iss") {
		opts.Issuer = stringPtr(p.str("iss", ""))
	}
	if p.has("aud") {
		opts.Audience = stringPtr(p.str("aud", ""))
	}
	issuer, err := jwt.NewSinhaJWT(key, opts)
	if err != nil {
		return 0, err
	}
	pair, err := issuer.IssuePair(p.str("sub", ""), claims)
	if err != nil {
		return 0, err
	}
	out := jwt.NewObject().
		Set("access", pair.Access).
		Set("refresh", pair.Refresh).
		Set("family", pair.Family).
		Set("access_expires_at", pair.AccessExpiresAt).
		Set("refresh_expires_at", pair.RefreshExpiresAt)
	if err := dumpStdout(out); err != nil {
		return 0, err
	}
	return 0, nil
}

func utf8Valid(data []byte) bool {
	return utf8.Valid(data)
}
