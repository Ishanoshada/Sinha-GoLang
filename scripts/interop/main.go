// Cross-language interoperability check against the Python reference package.
//
// By default this imports the PyPI-installed `Sinha` package (version 1.2.0).
// Set SINHA_PYTHON_PATH to a local Python reference checkout (for example
// ../sinha) to prepend that path to sys.path instead.
//
//	go run ./scripts/interop
//	SINHA_PYTHON_PATH=../sinha go run ./scripts/interop
//
// If Python or the reference package is missing, the check is skipped.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	cipherpkg "github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/jwt"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
	"github.com/Ishanoshada/Sinha-GoLang/rsa"
)

var (
	pythonCmd = "python3"
	refPath   string // empty means: use the PyPI-installed package
	checks    int
)

const helpText = `usage: interop [--source pypi|local] [--path DIR] [-h]

Cross-check the Go port against the Python reference package.

options:
  --source pypi|local   Import the PyPI-installed package (default) or a local
                        checkout directory (default ../sinha)
  --path DIR            Local Python reference checkout (implies --source local)
  -h, --help            show this help

Environment:
  PYTHON                Python interpreter (default: python on Windows, python3 elsewhere)
  SINHA_PYTHON_PATH     Local Python reference checkout (default source becomes local)
`

func parseArgs(argv []string) (string, string, error) {
	source := "pypi"
	path := ""
	if p := os.Getenv("SINHA_PYTHON_PATH"); p != "" {
		source = "local"
		path = p
	}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "-h" || arg == "--help":
			return "help", "", nil
		case arg == "--source":
			if i+1 >= len(argv) {
				return "", "", errors.New("argument --source: expected one argument")
			}
			i++
			source = argv[i]
		case strings.HasPrefix(arg, "--source="):
			source = strings.TrimPrefix(arg, "--source=")
		case arg == "--path":
			if i+1 >= len(argv) {
				return "", "", errors.New("argument --path: expected one argument")
			}
			i++
			path = argv[i]
			source = "local"
		case strings.HasPrefix(arg, "--path="):
			path = strings.TrimPrefix(arg, "--path=")
			source = "local"
		default:
			return "", "", fmt.Errorf("unrecognized argument: %s", arg)
		}
	}
	switch source {
	case "pypi":
		return "pypi", "", nil
	case "local":
		if path == "" {
			path = "../sinha"
		}
		abs, err := filepathAbs(path)
		if err != nil {
			return "", "", err
		}
		return "local", abs, nil
	default:
		return "", "", fmt.Errorf("argument --source: invalid choice: %q (choose from 'pypi', 'local')", source)
	}
}

func filepathAbs(path string) (string, error) {
	if len(path) > 0 && (path[0] == '/' || path[0] == '\\' || (len(path) > 1 && path[1] == ':')) {
		return path, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return wd + string(os.PathSeparator) + path, nil
}

type checkFailure struct{ msg string }

func (e *checkFailure) Error() string { return e.msg }

func eq(actual, expected any, label string) {
	if !reflect.DeepEqual(actual, expected) {
		panic(&checkFailure{fmt.Sprintf("%s:\n  got:  %#v\n  want: %#v", label, actual, expected)})
	}
	checks++
}

func ok(cond bool, label string) {
	if !cond {
		panic(&checkFailure{label})
	}
	checks++
}

func runSection(name string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if cf, isCheck := r.(*checkFailure); isCheck {
				err = cf
				return
			}
			panic(r)
		}
	}()
	return fn()
}

func pythonEnv() []string {
	return append(os.Environ(),
		"PYTHONIOENCODING=utf-8",
		"PYTHONUTF8=1",
	)
}

func pythonPrelude() string {
	if refPath != "" {
		quoted, _ := json.Marshal(refPath)
		return fmt.Sprintf("import sys, json\nsys.path.insert(0, %s)\nP = json.load(sys.stdin)\n", string(quoted))
	}
	return "import sys, json\nP = json.load(sys.stdin)\n"
}

func runPython(ctx context.Context, code string, input []byte) (string, string, error) {
	cmd := exec.CommandContext(ctx, pythonCmd, "-c", code)
	cmd.Dir = os.TempDir()
	cmd.Env = pythonEnv()
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func runPy(code string, payload map[string]any) (string, error) {
	input := []byte("null")
	if payload != nil {
		var err error
		input, err = json.Marshal(payload)
		if err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	stdout, stderr, err := runPython(ctx, pythonPrelude()+code, input)
	if err != nil {
		return "", fmt.Errorf("python reference failed: %v\nstderr:\n%s\nstdout:\n%s", err, stderr, stdout)
	}
	out := strings.ReplaceAll(stdout, "\r\n", "\n")
	return strings.TrimSpace(out), nil
}

func probePython() (bool, string, string, error) {
	probe := "import sys\n"
	if refPath != "" {
		quoted, _ := json.Marshal(refPath)
		probe += fmt.Sprintf("sys.path.insert(0, %s)\n", string(quoted))
	}
	probe += "import sinha\nprint(sinha.__version__)\nprint(sinha.__file__)\n"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stdout, stderr, err := runPython(ctx, probe, nil)
	if err != nil {
		return false, "", "", fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr))
	}
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(stdout), "\r\n", "\n"), "\n")
	version := ""
	location := ""
	if len(lines) > 0 {
		version = strings.TrimSpace(lines[0])
	}
	if len(lines) > 1 {
		location = strings.TrimSpace(lines[len(lines)-1])
	}
	return version == "1.2.0", version, location, nil
}

// ------------------------------------------------------------------ primitives

type primitivesOut struct {
	Hashes       []string `json:"hashes"`
	HashesRaw    []string `json:"hashes_raw"`
	Mac          string   `json:"mac"`
	Fingerprint  string   `json:"fingerprint"`
	WithCheck    string   `json:"with_check"`
	CheckLetters string   `json:"check_letters"`
	VerifyCheck  bool     `json:"verify_check"`
	Correct      []string `json:"correct"`
	RollHash     string   `json:"roll_hash"`
	RollBucket   int      `json:"roll_bucket"`
	FindAll      []int    `json:"find_all"`
	Derive       string   `json:"derive"`
	Entropy      float64  `json:"entropy"`
	Crack        string   `json:"crack"`
}

func primitives() error {
	messages := []string{
		"",
		"hello world",
		"\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf",
		"\u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca",
		"Sinha v1.2.0 - test",
	}
	demo := "\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86"
	haystack := "\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf\u0dc0 \u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf"
	pattern := "\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf"
	raw, err := runPy(`
import sinha
from sinha import SinhaRoll
msgs = P["messages"]
demo = P["demo"]
coded = sinha.with_check(demo)
typo = coded[:3] + ("\u0d85" if coded[3] != "\u0d85" else "\u0d86") + coded[4:]
roll = SinhaRoll(seed="demo")
print(json.dumps({
  "hashes": [sinha.sinha_hash(m, letters=43, group=8) for m in msgs],
  "hashes_raw": [sinha.sinha_hash(m, letters=43, group=0, normalize=False) for m in msgs],
  "mac": sinha.sinha_mac("secret-key", "hello world", letters=22),
  "fingerprint": sinha.fingerprint("ishan"),
  "with_check": coded,
  "check_letters": sinha.check_letters(demo),
  "verify_check": sinha.verify_check(coded),
  "correct": list(sinha.correct_check(typo)),
  "roll_hash": str(roll.hash("abc")),
  "roll_bucket": roll.bucket("key-1", 1024),
  "find_all": roll.find_all(P["haystack"], P["pattern"]),
  "derive": sinha.derive_key(b"password", b"salt", 10, 1).hex(),
  "entropy": sinha.estimate_entropy("MySecret123!"),
  "crack": sinha.crack_time(50, 1e10),
}, ensure_ascii=False))
`, map[string]any{"messages": messages, "demo": demo, "haystack": haystack, "pattern": pattern})
	if err != nil {
		return err
	}
	var out primitivesOut
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return fmt.Errorf("primitives: decode Python output: %w\n%s", err, raw)
	}

	hashes := make([]string, len(messages))
	hashesRaw := make([]string, len(messages))
	for i, msg := range messages {
		h, err := hashing.Hash(msg, 43, 8, true)
		if err != nil {
			return err
		}
		hashes[i] = h
		rawHash, err := hashing.Hash(msg, 43, 0, false)
		if err != nil {
			return err
		}
		hashesRaw[i] = rawHash
	}
	eq(hashes, out.Hashes, "sinhaHash grouped")
	eq(hashesRaw, out.HashesRaw, "sinhaHash raw")

	mac, err := hashing.MAC("secret-key", "hello world", 22)
	if err != nil {
		return err
	}
	eq(mac, out.Mac, "sinhaMac")

	fp, err := hashing.Fingerprint("ishan", 8)
	if err != nil {
		return err
	}
	eq(fp, out.Fingerprint, "fingerprint")

	coded, err := encoding.WithCheck(demo)
	if err != nil {
		return err
	}
	eq(coded, out.WithCheck, "withCheck")
	checkLetters, err := encoding.CheckLetters(demo)
	if err != nil {
		return err
	}
	eq(checkLetters, out.CheckLetters, "checkLetters")
	verify, err := encoding.VerifyCheck(coded)
	if err != nil {
		return err
	}
	eq(verify, out.VerifyCheck, "verifyCheck")
	codedRunes := []rune(coded)
	replacement := "\u0d85"
	if string(codedRunes[3]) == replacement {
		replacement = "\u0d86"
	}
	typo := string(codedRunes[:3]) + replacement + string(codedRunes[4:])
	fixed, status, err := encoding.CorrectCheck(typo)
	if err != nil {
		return err
	}
	eq([]string{fixed, status}, out.Correct, "correctCheck")

	roll, err := hashing.NewSinhaRoll("demo", true)
	if err != nil {
		return err
	}
	rollHash, err := roll.Hash("abc")
	if err != nil {
		return err
	}
	eq(strconv.FormatUint(rollHash, 10), out.RollHash, "SinhaRoll.hash")
	rollBucket, err := roll.Bucket("key-1", 1024)
	if err != nil {
		return err
	}
	eq(rollBucket, out.RollBucket, "SinhaRoll.bucket")
	eq(roll.FindAll(haystack, pattern), out.FindAll, "SinhaRoll.findAll")

	derived, err := kdf.DeriveKey([]byte("password"), []byte("salt"), 10, 1)
	if err != nil {
		return err
	}
	eq(hex.EncodeToString(derived), out.Derive, "deriveKey")

	entropy := kdf.EstimateEntropy("MySecret123!")
	if diff := entropy - out.Entropy; diff > 1e-9 || diff < -1e-9 {
		panic(&checkFailure{fmt.Sprintf("estimateEntropy: got %v, want %v", entropy, out.Entropy)})
	}
	checks++
	eq(kdf.CrackTime(50, 1e10), out.Crack, "crackTime")

	fmt.Println("  primitives: hash/MAC/check/roll/KDF match Python")
	return nil
}

// ----------------------------------------------------------------------- cipher

func pyStringResult(code string, payload map[string]any) (string, error) {
	raw, err := runPy(code, payload)
	if err != nil {
		return "", err
	}
	var out string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return "", fmt.Errorf("decode Python string result: %w\n%s", err, raw)
	}
	return out, nil
}

func cipherInterop() error {
	key, err := encoding.GenerateKey(11)
	if err != nil {
		return err
	}
	text := "\u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca, Hello! \u0dc1\u0dca\u200d\u0dbb\u0dd3"

	// Python encrypts -> Go decrypts (key mode).
	pyCt, err := runPy(`
import sinha
print(sinha.encrypt(P["text"], key=P["key"], group=8))
`, map[string]any{"text": text, "key": key})
	if err != nil {
		return err
	}
	goPlain, err := cipherpkg.DecryptString(pyCt, cipherpkg.Config{Key: &key})
	if err != nil {
		return fmt.Errorf("Go decrypt of Python key-mode ciphertext: %w", err)
	}
	eq(goPlain, text, "Go decrypts Python key-mode ciphertext")

	// Go encrypts -> Python decrypts (key mode).
	goCt, err := cipherpkg.Encrypt(text, cipherpkg.Config{Key: &key, Group: 8})
	if err != nil {
		return err
	}
	pyPlain, err := pyStringResult(`
import sinha
print(json.dumps(sinha.decrypt(P["ct"], key=P["key"]), ensure_ascii=False))
`, map[string]any{"ct": goCt, "key": key})
	if err != nil {
		return err
	}
	eq(pyPlain, text, "Python decrypts Go key-mode ciphertext")

	// Raw bytes both ways.
	rawBytes := []byte{0x00, 0x01, 0x02, 0xfe, 0xff, 0x10, 0x20}
	rawHex := hex.EncodeToString(rawBytes)
	pyBytesCt, err := runPy(`
import sinha
print(sinha.encrypt(bytes.fromhex(P["hex"]), key=P["key"], group=8))
`, map[string]any{"hex": rawHex, "key": key})
	if err != nil {
		return err
	}
	goBytes, err := cipherpkg.Decrypt(pyBytesCt, cipherpkg.Config{Key: &key})
	if err != nil {
		return fmt.Errorf("Go decrypt of Python raw-byte ciphertext: %w", err)
	}
	eq(hex.EncodeToString(goBytes), rawHex, "Go decrypts Python raw-byte ciphertext")

	goBytesCt, err := cipherpkg.Encrypt(rawBytes, cipherpkg.Config{Key: &key, Group: 8})
	if err != nil {
		return err
	}
	pyBytes, err := runPy(`
import sinha
print(sinha.decrypt(P["ct"], key=P["key"], as_str=False).hex())
`, map[string]any{"ct": goBytesCt, "key": key})
	if err != nil {
		return err
	}
	eq(pyBytes, rawHex, "Python decrypts Go raw-byte ciphertext")

	// Password mode (low cost for the test only).
	passphrase := "Vatu-lomi-kora-pale-dina-selu-mira-toka"
	pwText := "password-protected secret"
	pyPwCt, err := runPy(`
import sinha
print(sinha.encrypt(P["text"], P["pw"], logn=8, passes=1, group=8, allow_weak=True, unsafe_low_cost=True))
`, map[string]any{"text": pwText, "pw": passphrase})
	if err != nil {
		return err
	}
	goPwPlain, err := cipherpkg.DecryptString(pyPwCt, cipherpkg.Config{
		Password: &passphrase, Logn: 8, Passes: 1, UnsafeLowCost: true,
	})
	if err != nil {
		return fmt.Errorf("Go decrypt of Python password ciphertext: %w", err)
	}
	eq(goPwPlain, pwText, "Go decrypts Python password ciphertext")

	goPwCt, err := cipherpkg.Encrypt(pwText, cipherpkg.Config{
		Password: &passphrase, Logn: 8, Passes: 1, Group: 8,
		AllowWeak: true, UnsafeLowCost: true,
	})
	if err != nil {
		return err
	}
	pyPwOut, err := pyStringResult(`
import sinha
print(json.dumps(sinha.decrypt(P["ct"], P["pw"], logn=8, passes=1, unsafe_low_cost=True), ensure_ascii=False))
`, map[string]any{"ct": goPwCt, "pw": passphrase})
	if err != nil {
		return err
	}
	eq(pyPwOut, pwText, "Python decrypts Go password ciphertext")

	fmt.Println("  cipher: key/password/raw-byte cross-decryption succeeds")
	return nil
}

// -------------------------------------------------------------------------- rsa

type rsaOut struct {
	Fingerprint   string `json:"fingerprint"`
	NodeCtPlain   string `json:"node_ct_plain"`
	PyCt          string `json:"py_ct"`
	PySig         string `json:"py_sig"`
	VerifyNodeSig bool   `json:"verify_node_sig"`
	VerifyForged  bool   `json:"verify_forged"`
	PubReexport   string `json:"pub_reexport"`
	PrivReexport  string `json:"priv_reexport"`
	PrivD         string `json:"priv_d"`
}

func rsaInterop() error {
	pub, priv, err := rsa.GenerateKeypair(1024, true)
	if err != nil {
		return err
	}
	pubText, err := rsa.ExportPublic(pub, 8)
	if err != nil {
		return err
	}
	privText, err := rsa.ExportPrivate(priv, nil, rsa.ExportPrivateConfig{Group: 8})
	if err != nil {
		return err
	}
	nodePlain := "from node \u0d86\u0dba\u0dd4\u0db6\u0ddc\u0dc0\u0db1\u0dca"
	pyPlain := "from python \u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf"
	nodeSig, err := rsa.Sign("pay 100 LKR", priv, 8)
	if err != nil {
		return err
	}
	nodeCt, err := rsa.EncryptPK(nodePlain, pub, 8)
	if err != nil {
		return err
	}
	raw, err := runPy(`
import sinha
pub = sinha.import_public(P["pub"])
priv = sinha.import_private(P["priv"])
print(json.dumps({
  "fingerprint": sinha.key_fingerprint(pub, letters=16, group=4),
  "node_ct_plain": sinha.decrypt_pk(P["node_ct"], priv),
  "py_ct": sinha.encrypt_pk(P["py_plain"], pub, group=8),
  "py_sig": sinha.sign("pay 100 LKR", priv, group=8),
  "verify_node_sig": sinha.verify("pay 100 LKR", P["node_sig"], pub),
  "verify_forged": sinha.verify("pay 900 LKR", P["node_sig"], pub),
  "pub_reexport": sinha.export_public(pub, group=8),
  "priv_reexport": sinha.export_private(priv, None, group=8),
  "priv_d": str(priv.d),
}, ensure_ascii=False))
`, map[string]any{
		"pub": pubText, "priv": privText, "node_ct": nodeCt,
		"py_plain": pyPlain, "node_sig": nodeSig,
	})
	if err != nil {
		return err
	}
	var out rsaOut
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return fmt.Errorf("rsa: decode Python output: %w\n%s", err, raw)
	}

	fp, err := rsa.KeyFingerprint(pub, 16, 4)
	if err != nil {
		return err
	}
	eq(fp, out.Fingerprint, "RSA key fingerprint")
	eq(out.NodeCtPlain, nodePlain, "Python decrypts Go hybrid ciphertext")
	goPlain, err := rsa.DecryptPKString(out.PyCt, priv)
	if err != nil {
		return fmt.Errorf("Go decrypt of Python hybrid ciphertext: %w", err)
	}
	eq(goPlain, pyPlain, "Go decrypts Python hybrid ciphertext")
	eq(out.VerifyNodeSig, true, "Python verifies Go signature")
	eq(out.VerifyForged, false, "Python rejects forged message")
	ok(rsa.Verify("pay 100 LKR", out.PySig, pub), "Go verifies Python signature")

	pyPub, err := rsa.ImportPublic(out.PubReexport)
	if err != nil {
		return fmt.Errorf("Go import of Python-exported public key: %w", err)
	}
	fp2, err := rsa.KeyFingerprint(pyPub, 16, 4)
	if err != nil {
		return err
	}
	eq(fp2, out.Fingerprint, "Go imports Python-exported public key")

	pyPriv, err := rsa.ImportPrivate(out.PrivReexport, nil)
	if err != nil {
		return fmt.Errorf("Go import of Python-exported private key: %w", err)
	}
	eq(pyPriv.D.String(), out.PrivD, "Go imports Python-exported private key")

	fmt.Println("  rsa: public/private text, hybrid encryption and signatures interoperate")
	return nil
}

// -------------------------------------------------------------------------- jwt

type jwtOut struct {
	Text        string `json:"text"`
	Fingerprint string `json:"fingerprint"`
	KeyID       string `json:"key_id"`
	MacKey      string `json:"mac_key"`
	EncKey      string `json:"enc_key"`
	Signed      string `json:"signed"`
	SignedB64   string `json:"signed_b64"`
	Encrypted   string `json:"encrypted"`
	Nested      string `json:"nested"`
}

type claimSet struct {
	Role string `json:"role"`
	IAT  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
}

type jwtClaimsOut struct {
	Claims       claimSet `json:"claims"`
	ClaimsB64    claimSet `json:"claims_b64"`
	OtherClaims  claimSet `json:"other_claims"`
	EncClaims    claimSet `json:"enc_claims"`
	NestedClaims claimSet `json:"nested_claims"`
	NodeEnc      claimSet `json:"node_enc"`
	NodeNested   claimSet `json:"node_nested"`
}

func boolPtr(v bool) *bool        { return &v }
func floatPtr(v float64) *float64 { return &v }

func claimInt(claims *jwt.Object, name string) (int64, error) {
	v, ok := claims.Get(name)
	if !ok {
		return 0, fmt.Errorf("claim %q missing", name)
	}
	switch n := v.(type) {
	case int64:
		return n, nil
	case *big.Int:
		if !n.IsInt64() {
			return 0, fmt.Errorf("claim %q out of int64 range", name)
		}
		return n.Int64(), nil
	case float64:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("claim %q has type %T", name, v)
	}
}

func decodeClaims(token string, key *jwt.SinhaKey) (claimSet, error) {
	tok, err := jwt.DecodeComplete(token, key, jwt.DecodeOptions{Now: floatPtr(1700000001)})
	if err != nil {
		return claimSet{}, err
	}
	role, _ := tok.Claims.GetString("role")
	iat, err := claimInt(tok.Claims, "iat")
	if err != nil {
		return claimSet{}, err
	}
	exp, err := claimInt(tok.Claims, "exp")
	if err != nil {
		return claimSet{}, err
	}
	return claimSet{Role: role, IAT: iat, Exp: exp}, nil
}

func jwtInterop() error {
	rawKey := make([]byte, 32)
	for i := range rawKey {
		rawKey[i] = byte(i)
	}
	key, err := jwt.FromBytes(rawKey, nil)
	if err != nil {
		return err
	}
	pyOutRaw, err := runPy(`
from sinha.jwt import SinhaKey
import sinha.jwt as j
k = SinhaKey.from_bytes(bytes(range(32)))
print(json.dumps({
  "text": k.to_sinha_key(11),
  "fingerprint": k.fingerprint,
  "key_id": k.key_id,
  "mac_key": k.mac_key.hex(),
  "enc_key": k.enc_key.hex(),
  "signed": j.encode({"role": "admin"}, k, expires_in=3600, issued_at=True, now=1700000000, encoding="sinhala"),
  "signed_b64": j.encode({"role": "admin"}, k, expires_in=3600, issued_at=True, now=1700000000, encoding="b64"),
  "encrypted": j.encode({"role": "admin"}, k, mode="encrypt", expires_in=3600, issued_at=True, now=1700000000, encoding="b64"),
  "nested": j.encode({"role": "admin"}, k, mode="nested", expires_in=3600, issued_at=True, now=1700000000, encoding="b64"),
}, ensure_ascii=False))
`, nil)
	if err != nil {
		return err
	}
	var pyKeyOut jwtOut
	if err := json.Unmarshal([]byte(pyOutRaw), &pyKeyOut); err != nil {
		return fmt.Errorf("jwt: decode Python key output: %w\n%s", err, pyOutRaw)
	}

	keyText, err := key.ToSinhaKey(11)
	if err != nil {
		return err
	}
	eq(keyText, pyKeyOut.Text, "SinhaKey Sinhala text")
	eq(key.Fingerprint(), pyKeyOut.Fingerprint, "SinhaKey fingerprint")
	eq(key.KeyID(), pyKeyOut.KeyID, "SinhaKey key_id")
	eq(hex.EncodeToString(key.MacKey()), pyKeyOut.MacKey, "SinhaKey mac_key")
	eq(hex.EncodeToString(key.EncKey()), pyKeyOut.EncKey, "SinhaKey enc_key")

	claims := jwt.NewObject().Set("role", "admin")
	encOpts := func(mode, encoding string) jwt.EncodeOptions {
		o := jwt.EncodeOptions{
			Mode: mode, ExpiresIn: 3600, IssuedAt: boolPtr(true),
			Now: floatPtr(1700000000), Encoding: encoding,
		}
		return o
	}
	nodeSigned, err := jwt.Encode(claims, key, encOpts("sign", "sinhala"))
	if err != nil {
		return err
	}
	eq(nodeSigned, pyKeyOut.Signed, "deterministic Sinhala signed token")
	nodeSignedB64, err := jwt.Encode(claims, key, encOpts("sign", "b64"))
	if err != nil {
		return err
	}
	eq(nodeSignedB64, pyKeyOut.SignedB64, "deterministic b64 signed token")

	nodeEnc, err := jwt.Encode(claims, key, encOpts("encrypt", "sinhala"))
	if err != nil {
		return err
	}
	nodeNested, err := jwt.Encode(claims, key, encOpts("nested", "b64"))
	if err != nil {
		return err
	}

	pyDecodedRaw, err := runPy(`
import sinha.jwt as j
k = j.SinhaKey.from_bytes(bytes(range(32)))
print(json.dumps({
  "claims": j.decode(P["token"], k, now=1700000001),
  "claims_b64": j.decode(P["token_b64"], k, now=1700000001),
  "other_claims": j.decode(P["py_token"], k, now=1700000001),
  "enc_claims": j.decode(P["enc_token"], k, now=1700000001),
  "nested_claims": j.decode(P["nested_token"], k, now=1700000001),
  "node_enc": j.decode(P["node_enc"], k, now=1700000001),
  "node_nested": j.decode(P["node_nested"], k, now=1700000001),
}, ensure_ascii=False))
`, map[string]any{
		"token": nodeSigned, "token_b64": nodeSignedB64,
		"py_token":  pyKeyOut.SignedB64,
		"enc_token": pyKeyOut.Encrypted, "nested_token": pyKeyOut.Nested,
		"node_enc": nodeEnc, "node_nested": nodeNested,
	})
	if err != nil {
		return err
	}
	var pyDecoded jwtClaimsOut
	if err := json.Unmarshal([]byte(pyDecodedRaw), &pyDecoded); err != nil {
		return fmt.Errorf("jwt: decode Python claims output: %w\n%s", err, pyDecodedRaw)
	}
	want := claimSet{Role: "admin", IAT: 1700000000, Exp: 1700003600}
	eq(pyDecoded.Claims, want, "Python decodes Go Sinhala token")
	eq(pyDecoded.ClaimsB64, want, "Python decodes Go b64 token")
	eq(pyDecoded.OtherClaims, want, "Go/Python signed token parity")
	eq(pyDecoded.EncClaims, want, "Python decrypts Python encrypted token")
	eq(pyDecoded.NestedClaims, want, "Python decrypts Python nested token")
	eq(pyDecoded.NodeEnc, want, "Python decrypts Go encrypted token")
	eq(pyDecoded.NodeNested, want, "Python decrypts Go nested token")

	for _, tc := range []struct {
		label string
		token string
	}{
		{"Go decodes own Sinhala token", nodeSigned},
		{"Go decodes Python b64 token", pyKeyOut.SignedB64},
		{"Go decrypts Python encrypted token", pyKeyOut.Encrypted},
		{"Go decrypts Python nested token", pyKeyOut.Nested},
		{"Go decrypts own encrypted token", nodeEnc},
		{"Go decrypts own nested token", nodeNested},
	} {
		got, err := decodeClaims(tc.token, key)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.label, err)
		}
		eq(got, want, tc.label)
	}

	fmt.Println("  jwt: keys, signed/encrypted/nested tokens interoperate")
	return nil
}

func main() {
	if p := os.Getenv("PYTHON"); p != "" {
		pythonCmd = p
	} else if runtime.GOOS == "windows" {
		pythonCmd = "python"
	}
	source, path, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if source == "help" {
		fmt.Print(helpText)
		return
	}
	refPath = path
	if source == "local" {
		fmt.Printf("Interop against local Python reference at %s\n", refPath)
	} else {
		fmt.Println("Interop against PyPI-installed Python package (Sinha 1.2.0)")
	}

	available, version, location, probeErr := probePython()
	if !available {
		if source == "pypi" {
			fmt.Printf("SKIP: Python package Sinha 1.2.0 is not importable (%v)\n", probeErr)
			fmt.Println("      install it with: pip install Sinha==1.2.0")
		} else {
			fmt.Printf("SKIP: Python reference not available at %s (%v)\n", refPath, probeErr)
		}
		fmt.Println("      set SINHA_PYTHON_PATH to a local Python reference checkout to enable")
		return
	}
	fmt.Printf("Python sinha %s at %s\n", version, location)

	sections := []struct {
		name string
		fn   func() error
	}{
		{"primitives", primitives},
		{"cipher", cipherInterop},
		{"rsa", rsaInterop},
		{"jwt", jwtInterop},
	}
	for _, section := range sections {
		if err := runSection(section.name, section.fn); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", section.name, err)
			os.Exit(1)
		}
	}
	fmt.Printf("Interop OK \u2714 (%d checks)\n", checks)
}
