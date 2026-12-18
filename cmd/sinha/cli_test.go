package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

var testBinary string

func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("", "sinha-cli-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	name := "sinha-test"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	testBinary = filepath.Join(tmp, name)
	build := exec.Command("go", "build", "-o", testBinary, ".")
	var buildOut bytes.Buffer
	build.Stdout = &buildOut
	build.Stderr = &buildOut
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "go build failed: %v\n%s", err, buildOut.String())
		_ = os.RemoveAll(tmp)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func invokeCLI(t *testing.T, args []string, stdin string, env ...string) cliResult {
	t.Helper()
	return invokeCLIBytes(t, args, []byte(stdin), env...)
}

func invokeCLIBytes(t *testing.T, args []string, stdin []byte, env ...string) cliResult {
	t.Helper()
	cmd := exec.Command(testBinary, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = append(os.Environ(), env...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("running %v: %v", args, err)
		}
	}
	return cliResult{code: code, stdout: out.String(), stderr: errBuf.String()}
}

func mustInvokeCLI(t *testing.T, stdin string, args ...string) cliResult {
	t.Helper()
	r := invokeCLI(t, args, stdin)
	if r.code != 0 {
		t.Fatalf("sinha %v exited %d\nstdout: %s\nstderr: %s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

func stripSpaces(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func TestCLIHelpVersionAndErrors(t *testing.T) {
	r := invokeCLI(t, nil, "")
	if r.code != 0 || !strings.Contains(r.stdout, "sinha") {
		t.Fatalf("help: %+v", r)
	}
	r = invokeCLI(t, []string{"--version"}, "")
	if r.code != 0 || strings.TrimSpace(r.stdout) != "sinha 1.2.0" {
		t.Fatalf("version: %+v", r)
	}
	missing := filepath.Join(t.TempDir(), "no_such_sinha_file.bin")
	r = invokeCLI(t, []string{"hash-file", missing}, "")
	if r.code != 1 || !strings.Contains(r.stderr, "error:") {
		t.Fatalf("missing hash-file: %+v", r)
	}
	r = invokeCLI(t, []string{"no-such-command"}, "")
	if r.code != 2 {
		t.Fatalf("unknown command code=%d out=%q err=%q", r.code, r.stdout, r.stderr)
	}
}

func TestCLIKeygenEncryptDecryptKeyMode(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "keygen").stdout)
	if n := utf8.RuneCountInString(stripSpaces(key)); n != 44 {
		t.Fatalf("key has %d letters", n)
	}
	plain := "\u0d86\u0dba\u0dd4\u0db6\u0ddd\u0dc0\u0db1\u0dca"
	ct := strings.TrimSpace(mustInvokeCLI(t, "", "encrypt", plain, "-k", key).stdout)
	pt := strings.TrimSpace(mustInvokeCLI(t, "", "decrypt", ct, "-k", key).stdout)
	if pt != plain {
		t.Fatalf("decrypted %q, want %q", pt, plain)
	}
}

func TestCLIPassphraseAndPasswordMode(t *testing.T) {
	pp := strings.TrimSpace(mustInvokeCLI(t, "", "passphrase", "--bits", "128").stdout)
	if pp == "" {
		t.Fatal("empty passphrase")
	}
	r := invokeCLI(t, []string{"encrypt", "hello", "-p", "weak", "--logn", "8", "--unsafe-low-cost"}, "")
	if r.code != 1 || !strings.Contains(r.stderr, "error:") {
		t.Fatalf("weak password: %+v", r)
	}
	ct := strings.TrimSpace(mustInvokeCLI(t, "", "encrypt", "hello", "-p", pp, "--logn", "8", "--unsafe-low-cost").stdout)
	pt := strings.TrimSpace(mustInvokeCLI(t, "", "decrypt", ct, "-p", pp, "--logn", "8", "--unsafe-low-cost").stdout)
	if pt != "hello" {
		t.Fatalf("decrypted %q", pt)
	}
}

func TestCLIFileEncryptDecryptAndKeyFile(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "keygen").stdout)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.txt")
	srcPath := filepath.Join(dir, "plain.bin")
	ctPath := filepath.Join(dir, "cipher.txt")
	outPath := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(keyPath, []byte(key+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte{0x00, 0x01}, []byte("sinha-bytes")...)
	if err := os.WriteFile(srcPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	mustInvokeCLI(t, "", "encrypt", "-f", srcPath, "--key-file", keyPath, "-o", ctPath)
	mustInvokeCLI(t, "", "decrypt", "-f", ctPath, "--key-file", keyPath, "--bytes", "-o", outPath)
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("decrypted bytes %x, want %x", got, raw)
	}
	// Raw bytes to stdout must not gain a trailing newline.
	res := invokeCLIBytes(t, []string{"decrypt", "-f", ctPath, "--key-file", keyPath, "--bytes"}, nil)
	if res.code != 0 || !bytes.Equal([]byte(res.stdout), raw) {
		t.Fatalf("decrypt --bytes stdout code=%d got=%x err=%s", res.code, []byte(res.stdout), res.stderr)
	}
}

func TestCLIHashFingerprintMACAndVerify(t *testing.T) {
	digest := strings.TrimSpace(mustInvokeCLI(t, "", "hash", "hello", "--group", "8").stdout)
	if n := utf8.RuneCountInString(stripSpaces(digest)); n != 43 {
		t.Fatalf("digest has %d letters: %q", n, digest)
	}
	fp := strings.TrimSpace(mustInvokeCLI(t, "", "fingerprint", "ishan").stdout)
	if n := utf8.RuneCountInString(fp); n != 8 {
		t.Fatalf("fingerprint has %d letters", n)
	}
	tag := strings.TrimSpace(mustInvokeCLI(t, "", "mac", "k1", "msg").stdout)
	r := mustInvokeCLI(t, "", "mac-verify", "k1", tag, "msg")
	if strings.TrimSpace(r.stdout) != "True" {
		t.Fatalf("mac-verify valid = %q", r.stdout)
	}
	r = invokeCLI(t, []string{"mac-verify", "k2", tag, "msg"}, "")
	if r.code != 1 || strings.TrimSpace(r.stdout) != "False" {
		t.Fatalf("mac-verify invalid = %+v", r)
	}
	// stdin input
	in := mustInvokeCLI(t, "hello", "hash", "--letters", "43")
	if !strings.HasPrefix(strings.TrimSpace(in.stdout), strings.Split(digest, " ")[0]) {
		// default group differs, so compare ungrouped hashes instead
		a := stripSpaces(mustInvokeCLI(t, "", "hash", "--text", "hello").stdout)
		if stripSpaces(in.stdout) != a {
			t.Fatalf("stdin hash %q != text hash %q", in.stdout, a)
		}
	}
}

func TestCLIHashAutoFileHashFileAndHashVerify(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "sample.py")
	if err := os.WriteFile(sample, []byte("print('sinha')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	digestFlag := strings.TrimSpace(mustInvokeCLI(t, "", "hash", "-f", sample, "--group", "8").stdout)
	digestPos := strings.TrimSpace(mustInvokeCLI(t, "", "hash", sample, "--group", "8").stdout)
	if digestPos != digestFlag {
		t.Fatalf("positional digest %q != -f digest %q", digestPos, digestFlag)
	}
	digestHF := strings.TrimSpace(mustInvokeCLI(t, "", "hash-file", sample, "--group", "8").stdout)
	if digestHF != digestFlag {
		t.Fatalf("hash-file digest %q != %q", digestHF, digestFlag)
	}
	digestText := strings.TrimSpace(mustInvokeCLI(t, "", "hash", "--text", sample, "--group", "8").stdout)
	if digestText == digestFlag {
		t.Fatal("--text should hash the path string, not the file")
	}
	miss := invokeCLI(t, []string{"hash-file", sample + "missing"}, "")
	if miss.code != 1 || !strings.Contains(miss.stderr, "error:") {
		t.Fatalf("missing hash-file: %+v", miss)
	}
	r := mustInvokeCLI(t, "", "hash-verify", digestFlag, sample)
	if strings.TrimSpace(r.stdout) != "True" {
		t.Fatalf("hash-verify file = %+v", r)
	}
	r = mustInvokeCLI(t, "", "hash-verify", stripSpaces(digestFlag), "-f", sample)
	if strings.TrimSpace(r.stdout) != "True" {
		t.Fatalf("hash-verify ungrouped -f = %+v", r)
	}
	r = invokeCLI(t, []string{"hash-verify", digestFlag, "wrong text"}, "")
	if r.code != 1 || strings.TrimSpace(r.stdout) != "False" {
		t.Fatalf("hash-verify wrong = %+v", r)
	}
	r = invokeCLI(t, []string{"hash", "x", "-f", sample}, "")
	if r.code != 1 || !strings.Contains(r.stderr, "Provide either positional text or --file, not both") {
		t.Fatalf("conflicting input: %+v", r)
	}
}

func TestCLIRollCheckPasswordKDFAndSmoke(t *testing.T) {
	r := mustInvokeCLI(t, "", "roll", "--seed", "demo", "hash", "abc")
	out := strings.TrimSpace(r.stdout)
	if out == "" {
		t.Fatal("empty roll hash")
	}
	for _, ch := range out {
		if ch < '0' || ch > '9' {
			t.Fatalf("roll hash not digits: %q", out)
		}
	}
	r = mustInvokeCLI(t, "", "roll", "--seed", "demo", "bucket", "abc", "--buckets", "16")
	var bucket int
	if _, err := fmt.Sscanf(strings.TrimSpace(r.stdout), "%d", &bucket); err != nil || bucket < 0 || bucket >= 16 {
		t.Fatalf("bucket = %q (%v)", r.stdout, err)
	}
	r = mustInvokeCLI(t, "", "roll", "--seed", "demo", "find", "abcabc", "abc")
	if strings.TrimSpace(r.stdout) != "[0, 3]" {
		t.Fatalf("find = %q", r.stdout)
	}
	r = invokeCLI(t, []string{"roll", "--seed", "demo", "bucket", "abc"}, "")
	if r.code != 2 {
		t.Fatalf("missing --buckets code=%d err=%q", r.code, r.stderr)
	}

	demo := "\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86"
	coded := strings.TrimSpace(mustInvokeCLI(t, "", "check", "encode", demo).stdout)
	r = invokeCLI(t, []string{"check", "verify", coded}, "")
	if r.code != 0 || strings.TrimSpace(r.stdout) != "True" {
		t.Fatalf("check verify = %+v", r)
	}
	runes := []rune(coded)
	repl := "\u0d85"
	if string(runes[2]) == repl {
		repl = "\u0d86"
	}
	typo := string(runes[:2]) + repl + string(runes[3:])
	r = mustInvokeCLI(t, "", "check", "correct", typo)
	if !strings.Contains(r.stdout, coded) || !strings.Contains(r.stdout, "[corrected@2]") {
		t.Fatalf("correct typo = %+v", r)
	}
	r = mustInvokeCLI(t, "", "password", "check", "MySecret123!")
	if !strings.Contains(r.stdout, "entropy:") {
		t.Fatalf("password check = %+v", r)
	}
	r = mustInvokeCLI(t, "", "kdf", "calibrate", "--seconds", "0.1")
	if !strings.Contains(r.stdout, "logn=") {
		t.Fatalf("calibrate = %+v", r)
	}
	r = mustInvokeCLI(t, "", "kdf", "derive", "pw", "salt", "--logn", "8", "--passes", "1")
	derived := strings.TrimSpace(r.stdout)
	if len(derived) != 64 {
		t.Fatalf("derived hex len=%d", len(derived))
	}
	if _, err := fmt.Sscanf(derived, "%x", new(string)); err != nil {
		// fmt.Sscanf %x into string does not validate; check hex digits manually
		for _, ch := range derived {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
				t.Fatalf("derived not hex: %q", derived)
			}
		}
	}
	r = mustInvokeCLI(t, "", "smoke")
	if !strings.Contains(r.stdout, "All functions OK") || !strings.Contains(r.stdout, "== rsa (public key) ==") {
		t.Fatalf("smoke output = %+v", r)
	}
}

func TestCLIRSAFullFlow(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "a.pub")
	prv := filepath.Join(dir, "a.key")
	r := mustInvokeCLI(t, "", "rsa", "keygen", "--bits", "1024", "--unsafe-small", "--pub-out", pub, "--priv-out", prv)
	if !strings.Contains(r.stderr, "UNENCRYPTED") {
		t.Fatalf("missing unencrypted warning: %q", r.stderr)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(prv)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("private key mode = %o", info.Mode().Perm())
		}
	}
	r = invokeCLI(t, []string{"rsa", "keygen", "--bits", "1024", "--unsafe-small", "--pub-out", pub, "--priv-out", prv}, "")
	if r.code != 1 {
		t.Fatalf("overwrite keygen code=%d err=%q", r.code, r.stderr)
	}
	plain := "hello \u0d86\u0dba\u0dd4\u0db6\u0ddd\u0dc0\u0db1\u0dca"
	token := strings.TrimSpace(mustInvokeCLI(t, "", "rsa", "encrypt", "--pub", pub, "--text", plain).stdout)
	got := strings.TrimSpace(mustInvokeCLI(t, "", "rsa", "decrypt", "--priv", prv, "--text", token).stdout)
	if got != plain {
		t.Fatalf("rsa decrypt = %q, want %q", got, plain)
	}
	sig := strings.TrimSpace(mustInvokeCLI(t, "", "rsa", "sign", "--priv", prv, "--text", "msg").stdout)
	r = mustInvokeCLI(t, "", "rsa", "verify", "--pub", pub, "--sig", sig, "--text", "msg")
	if strings.TrimSpace(r.stdout) != "True" {
		t.Fatalf("rsa verify = %+v", r)
	}
	r = invokeCLI(t, []string{"rsa", "verify", "--pub", pub, "--sig", sig, "--text", "other"}, "")
	if r.code != 1 || strings.TrimSpace(r.stdout) != "False" {
		t.Fatalf("rsa verify other = %+v", r)
	}
	mustInvokeCLI(t, "", "rsa", "fingerprint", "--pub", pub)
}

func testProtectedRSAFlow(t *testing.T, name string, extra []string, use []string) {
	t.Helper()
	dir := t.TempDir()
	pub := filepath.Join(dir, name+".pub")
	prv := filepath.Join(dir, name+".key")
	pw := strings.TrimSpace(mustInvokeCLI(t, "", "passphrase", "--bits", "128").stdout)
	args := []string{"rsa", "keygen", "--bits", "1024", "--unsafe-small", "--pub-out", pub, "--priv-out", prv, "-p", pw}
	args = append(args, extra...)
	r := mustInvokeCLI(t, "", args...)
	if strings.Contains(r.stderr, "UNENCRYPTED") {
		t.Fatalf("protected key warned unencrypted: %q", r.stderr)
	}
	token := strings.TrimSpace(mustInvokeCLI(t, "", "rsa", "encrypt", "--pub", pub, "--text", "hi").stdout)
	decArgs := append([]string{"rsa", "decrypt", "--priv", prv, "--text", token, "-p", pw}, use...)
	if out := strings.TrimSpace(mustInvokeCLI(t, "", decArgs...).stdout); out != "hi" {
		t.Fatalf("protected decrypt = %q", out)
	}
	signArgs := append([]string{"rsa", "sign", "--priv", prv, "--text", "m", "-p", pw}, use...)
	sig := strings.TrimSpace(mustInvokeCLI(t, "", signArgs...).stdout)
	mustInvokeCLI(t, "", "rsa", "verify", "--pub", pub, "--sig", sig, "--text", "m")
	badArgs := append([]string{"rsa", "decrypt", "--priv", prv, "--text", token, "-p", "nope"}, use...)
	if r := invokeCLI(t, badArgs, ""); r.code != 1 {
		t.Fatalf("wrong password code=%d", r.code)
	}
}

func TestCLIProtectedRSAKeyScrypt(t *testing.T) {
	testProtectedRSAFlow(t, "s", []string{"--scrypt-logn", "15"}, nil)
}

func TestCLIProtectedRSAKeySinhaKDF(t *testing.T) {
	cost := []string{"--kdf", "sinha", "--logn", "8", "--unsafe-low-cost"}
	testProtectedRSAFlow(t, "k", cost, cost)
}

func TestCLIJWTEncodeDecodeInspect(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	for _, extra := range [][]string{
		{},
		{"--ascii"},
		{"--mode", "encrypt"},
		{"--mode", "nested", "--ascii"},
	} {
		args := []string{"jwt", "encode", "-k", key, "--claims", `{"r":"x"}`, "--sub", "u"}
		args = append(args, extra...)
		tok := strings.TrimSpace(mustInvokeCLI(t, "", args...).stdout)
		dec := mustInvokeCLI(t, "", "jwt", "decode", "-k", key, tok)
		var obj map[string]any
		if err := json.Unmarshal([]byte(dec.stdout), &obj); err != nil {
			t.Fatalf("decode output not JSON: %v\n%s", err, dec.stdout)
		}
		claims, _ := obj["claims"].(map[string]any)
		if claims["r"] != "x" {
			t.Fatalf("decode claims r = %v (full %s)", claims["r"], dec.stdout)
		}
		insp := mustInvokeCLI(t, "", "jwt", "inspect", tok)
		if !strings.Contains(insp.stderr, "# UNVERIFIED - do not trust") {
			t.Fatalf("inspect stderr = %q", insp.stderr)
		}
		var info map[string]any
		if err := json.Unmarshal([]byte(insp.stdout), &info); err != nil {
			t.Fatalf("inspect output not JSON: %v\n%s", err, insp.stdout)
		}
		if info["verified"] != false {
			t.Fatalf("inspect verified = %v", info["verified"])
		}
	}
}

func TestCLIJWTSignVerifyEncryptDecryptCommands(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	dir := t.TempDir()
	kf := filepath.Join(dir, "k")
	if err := os.WriteFile(kf, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(kf, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tok := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "sign", "--key-file", kf, "--claims", `{"a":1}`, "--ascii").stdout)
	if r := invokeCLI(t, []string{"jwt", "verify", "--key-file", kf, "-q", tok}, ""); r.code != 0 {
		t.Fatalf("verify signed = %+v", r)
	}
	if r := invokeCLI(t, []string{"jwt", "decrypt", "--key-file", kf, "-q", tok}, ""); r.code != 1 {
		t.Fatalf("decrypt signed = %+v", r)
	}
	enc := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "encrypt", "--key-file", kf, "--claims", `{"a":2}`, "--ascii").stdout)
	if r := invokeCLI(t, []string{"jwt", "decrypt", "--key-file", kf, "-q", enc}, ""); r.code != 0 {
		t.Fatalf("decrypt encrypted = %+v", r)
	}
	if r := invokeCLI(t, []string{"jwt", "verify", "--key-file", kf, "-q", enc}, ""); r.code != 1 {
		t.Fatalf("verify encrypted = %+v", r)
	}
	out := mustInvokeCLI(t, "", "jwt", "decode", "--key-file", kf, "--claims-only", enc).stdout
	var claims map[string]any
	if err := json.Unmarshal([]byte(out), &claims); err != nil || claims["a"] != float64(2) {
		t.Fatalf("claims-only = %q (%v)", out, err)
	}
	info := mustInvokeCLI(t, "", "jwt", "keyinfo", "--key-file", kf).stdout
	if strings.Contains(info, key) {
		t.Fatalf("keyinfo leaked key: %q", info)
	}
	// stdin key
	stdinInfo := mustInvokeCLI(t, key+"\n", "jwt", "keyinfo", "--key-stdin")
	if !strings.Contains(stdinInfo.stdout, "\"bits\": 256") {
		t.Fatalf("key-stdin info = %+v", stdinInfo)
	}
}

func TestCLIJWTKeygenOutPrivateAndNoOverwrite(t *testing.T) {
	kf := filepath.Join(t.TempDir(), "k")
	r := mustInvokeCLI(t, "", "jwt", "keygen", "--out", kf)
	if !strings.Contains(r.stderr, "key written to") {
		t.Fatalf("keygen --out stderr = %q", r.stderr)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(kf)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %o", info.Mode().Perm())
		}
	}
	r = invokeCLI(t, []string{"jwt", "keygen", "--out", kf}, "")
	if r.code != 1 {
		t.Fatalf("overwrite keygen code=%d err=%q", r.code, r.stderr)
	}
}

func TestCLIJWTRekeyAndPair(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	mustInvokeCLI(t, "", "jwt", "keygen", "--out", a)
	mustInvokeCLI(t, "", "jwt", "keygen", "--out", b)
	for _, mode := range []string{"sign", "encrypt", "nested"} {
		tok := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "encode", "--key-file", a, "--mode", mode, "--claims", `{"r":1}`).stdout)
		newTok := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "rekey", "--old-key-file", a, "--new-key-file", b, tok).stdout)
		if r := invokeCLI(t, []string{"jwt", "decode", "--key-file", b, "-q", newTok}, ""); r.code != 0 {
			t.Fatalf("rekey %s decode new = %+v", mode, r)
		}
		if r := invokeCLI(t, []string{"jwt", "decode", "--key-file", a, "-q", newTok}, ""); r.code != 1 {
			t.Fatalf("rekey %s decode old = %+v", mode, r)
		}
	}
	out := mustInvokeCLI(t, "", "jwt", "pair", "--key-file", a, "--sub", "u1", "--ascii").stdout
	var pair map[string]any
	if err := json.Unmarshal([]byte(out), &pair); err != nil {
		t.Fatalf("pair output not JSON: %v\n%s", err, out)
	}
	access, _ := pair["access"].(string)
	if access == "" {
		t.Fatalf("pair missing access: %s", out)
	}
	if r := invokeCLI(t, []string{"jwt", "decode", "--key-file", a, "-q", access}, ""); r.code != 0 {
		t.Fatalf("pair access decode = %+v", r)
	}
	if _, ok := pair["access_expires_at"]; !ok {
		t.Fatalf("pair missing access_expires_at: %s", out)
	}
}

func TestCLIJWTRecodeCommand(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	tok := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "encode", "-k", key, "--claims", `{"a":1}`).stdout)
	asc := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "recode", tok).stdout)
	for _, ch := range asc {
		if ch > 127 {
			t.Fatalf("recode ascii contains non-ASCII %q", ch)
		}
	}
	if r := invokeCLI(t, []string{"jwt", "decode", "-k", key, "-q", asc}, ""); r.code != 0 {
		t.Fatalf("decode recoded = %+v", r)
	}
	back := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "recode", "--sinhala", asc).stdout)
	if back != tok {
		t.Fatalf("recode round-trip mismatch")
	}
}

func TestCLIJWTKeyFromEnvAndStdin(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	if r := invokeCLI(t, []string{"jwt", "keyinfo", "--key-env", "TEST_SINHA_KEY"}, "", "TEST_SINHA_KEY="+key); r.code != 0 {
		t.Fatalf("key-env = %+v", r)
	}
	if r := invokeCLI(t, []string{"jwt", "keyinfo", "--key-env", "NOPE_UNSET_VAR"}, ""); r.code != 1 {
		t.Fatalf("key-env unset = %+v", r)
	}
	// SINHA_JWT_KEY fallback
	if r := invokeCLI(t, []string{"jwt", "keyinfo"}, "", "SINHA_JWT_KEY="+key); r.code != 0 {
		t.Fatalf("SINHA_JWT_KEY fallback = %+v", r)
	}
	// token and claims from stdin
	tok := strings.TrimSpace(mustInvokeCLI(t, `{"from_stdin":true}`, "jwt", "encode", "-k", key, "--claims", "-").stdout)
	dec := mustInvokeCLI(t, tok+"\n", "jwt", "decode", "-k", key, "-")
	if !strings.Contains(dec.stdout, `"from_stdin": true`) {
		t.Fatalf("stdin token decode = %s", dec.stdout)
	}
}

func TestCLIJWTOutputEscapesTerminalAttacks(t *testing.T) {
	key := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	claims := `{"name":"a\u202eb\u001b[31mred\u0085"}`
	tok := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "encode", "-k", key, "--claims", claims).stdout)
	out := mustInvokeCLI(t, "", "jwt", "decode", "-k", key, tok).stdout
	for _, bad := range []string{"\u202e", "\x1b", "\u0085"} {
		if strings.Contains(out, bad) {
			t.Fatalf("output contains raw %q: %q", bad, out)
		}
	}
	if !strings.Contains(out, `\u202e`) || !strings.Contains(out, `\u001b`) || !strings.Contains(out, `\u0085`) {
		t.Fatalf("output lacks escapes: %q", out)
	}
}

func TestCLIJWTInvalidExitCode(t *testing.T) {
	k1 := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	k2 := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "keygen").stdout)
	tok := strings.TrimSpace(mustInvokeCLI(t, "", "jwt", "encode", "-k", k1).stdout)
	r := invokeCLI(t, []string{"jwt", "decode", "-k", k2, tok}, "")
	if r.code != 1 || !strings.Contains(r.stderr, "INVALID") {
		t.Fatalf("invalid decode = %+v", r)
	}
	if !strings.Contains(r.stderr, "InvalidSignatureError") {
		t.Fatalf("invalid decode class missing: %q", r.stderr)
	}
	r = invokeCLI(t, []string{"jwt", "decode", "-k", k2, "-q", tok}, "")
	if r.code != 1 || r.stderr != "" {
		t.Fatalf("quiet invalid decode = %+v", r)
	}
	// warnings from inline keys should be suppressed by -q
	if strings.Contains(r.stderr, "warning") {
		t.Fatalf("quiet decode printed warning: %q", r.stderr)
	}
}
