// Sinha benchmark suite (Go port of scripts/benchmark.py / Node benchmark.js).
//
// Prints GitHub-flavoured Markdown (used for release notes).
//
//	go run ./scripts/benchmark                  # full run, Markdown to stdout
//	go run ./scripts/benchmark --quick          # CI smoke run (skips 1 MB, fewer repeats)
//	go run ./scripts/benchmark --json out.json  # also write machine-readable results
//	go run ./scripts/benchmark --only jwt rsa   # sections: aead kdf rsa jwt
//
// Method: each operation is warmed up, the loop count is auto-scaled so a timing
// sample lasts >= ~0.2 s, and several samples are taken. The *median* is reported
// (robust against noisy CI machines) together with the best sample. Slow
// operations (>0.5 s each) are run once or twice instead of being repeated.
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Ishanoshada/Sinha-GoLang/cipher"
	"github.com/Ishanoshada/Sinha-GoLang/encoding"
	"github.com/Ishanoshada/Sinha-GoLang/hashing"
	"github.com/Ishanoshada/Sinha-GoLang/jwt"
	"github.com/Ishanoshada/Sinha-GoLang/kdf"
	"github.com/Ishanoshada/Sinha-GoLang/rsa"
)

const (
	version = "1.2.0"
	mb      = 1024 * 1024
)

var sections = []string{"aead", "kdf", "rsa", "jwt"}

type measurement struct {
	Name      string  `json:"name"`
	MedianMS  float64 `json:"median_ms"`
	BestMS    float64 `json:"best_ms"`
	OpsPerSec float64 `json:"ops_per_sec"`
	Loops     int     `json:"loops"`
	Samples   int     `json:"samples"`
}

type resultMap map[string]measurement

type runOptions struct {
	quick bool
	only  []string
	json  string
}

func median(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

func measure(fn func() error, quick bool, name string) (measurement, error) {
	if err := fn(); err != nil { // warm-up (imports, caches, lazy sub-keys)
		return measurement{}, err
	}
	// Calibrate over several calls: Windows timers can report a zero elapsed
	// time for a single very fast operation, which would otherwise inflate the
	// loop count to the 200,000 cap.
	calibStart := time.Now()
	calibLoops := 0
	var single float64
	for {
		if err := fn(); err != nil {
			return measurement{}, err
		}
		calibLoops++
		elapsed := time.Since(calibStart)
		if elapsed >= 10*time.Millisecond || calibLoops >= 1000 {
			single = math.Max(elapsed.Seconds()/float64(calibLoops), 1e-9)
			break
		}
	}

	target := 0.2
	if quick {
		target = 0.05
	}
	var loops, samples int
	if single >= 3.0 {
		loops = 1
		samples = 1
	} else if single >= 0.5 {
		loops = 1
		samples = 2
	} else {
		loops = int(math.Max(1, math.Min(math.Trunc(target/single), 200000)))
		if quick {
			samples = 3
		} else {
			samples = 7
		}
	}

	perOp := make([]float64, 0, samples)
	for s := 0; s < samples; s++ {
		start := time.Now()
		for i := 0; i < loops; i++ {
			if err := fn(); err != nil {
				return measurement{}, err
			}
		}
		perOp = append(perOp, time.Since(start).Seconds()/float64(loops))
	}
	med := median(perOp)
	best := perOp[0]
	for _, v := range perOp[1:] {
		if v < best {
			best = v
		}
	}
	return measurement{
		Name:      name,
		MedianMS:  med * 1e3,
		BestMS:    best * 1e3,
		OpsPerSec: 1.0 / med,
		Loops:     loops,
		Samples:   samples,
	}, nil
}

func groupThousands(s string) string {
	// s is an unsigned decimal string, possibly with a fractional part.
	parts := strings.SplitN(s, ".", 2)
	whole := parts[0]
	var b strings.Builder
	for i, ch := range whole {
		if i > 0 && (len(whole)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(ch)
	}
	if len(parts) == 2 {
		b.WriteByte('.')
		b.WriteString(parts[1])
	}
	return b.String()
}

func fmtNumber(value float64, digits int) string {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "-"
	}
	return groupThousands(strconv.FormatFloat(value, 'f', digits, 64))
}

func fmtMs(ms float64) string {
	if ms >= 100 {
		return fmtNumber(ms, 0) + " ms"
	}
	if ms >= 1 {
		return strconv.FormatFloat(ms, 'f', 2, 64) + " ms"
	}
	return strconv.FormatFloat(ms, 'f', 3, 64) + " ms"
}

func table(headers []string, rows [][]string) {
	fmt.Println("| " + strings.Join(headers, " | ") + " |")
	marks := make([]string, len(headers))
	for i := range marks {
		marks[i] = ":---"
	}
	fmt.Println("| " + strings.Join(marks, " | ") + " |")
	for _, row := range rows {
		fmt.Println("| " + strings.Join(row, " | ") + " |")
	}
	fmt.Println()
}

func mbps(size int, ms float64) string {
	if size <= 0 || ms <= 0 {
		return "-"
	}
	return fmtNumber(float64(size)/mb/(ms/1e3), 2) + " MB/s"
}

type systemInfo struct {
	Platform string `json:"platform"`
	Go       string `json:"go"`
	CPU      string `json:"cpu"`
	Sinha    string `json:"sinha"`
}

func cpuModel() string {
	for _, key := range []string{"PROCESSOR_IDENTIFIER", "PROCESSOR_MODEL", "RUNNER_NAME"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "model name") {
				if _, rest, ok := strings.Cut(line, ":"); ok {
					if v := strings.TrimSpace(rest); v != "" {
						return v
					}
				}
			}
		}
	}
	if runtime.GOOS == "darwin" {
		if out, err := runCommand("sysctl", "-n", "machdep.cpu.brand_string"); err == nil {
			if v := strings.TrimSpace(out); v != "" {
				return v
			}
		}
	}
	return "virtual CPU (" + runtime.GOARCH + ")"
}

func runCommand(name string, args ...string) (string, error) {
	// Kept tiny and local so the benchmark remains fully self-contained.
	cmd := exec.Command(name, args...)
	out, err := cmd.Output()
	return string(out), err
}

func getSystemInfo() systemInfo {
	return systemInfo{
		Platform: fmt.Sprintf("%s %s (%s)", runtime.GOOS, runtime.GOARCH, runtime.Version()),
		Go:       fmt.Sprintf("%s (%s/%s)", runtime.Version(), runtime.GOOS, runtime.GOARCH),
		CPU:      cpuModel(),
		Sinha:    version,
	}
}

// --------------------------------------------------------------------------
func benchAEAD(quick bool, out resultMap) error {
	fmt.Print("### 1. Symmetric Crypto & Hashing (AEAD)\n\n")
	key, err := encoding.GenerateKey(11)
	if err != nil {
		return err
	}
	sizes := []struct {
		label string
		size  int
	}{
		{"Empty", 0},
		{"1 KB", 1024},
		{"100 KB", 100 * 1024},
	}
	if !quick {
		sizes = append(sizes, struct {
			label string
			size  int
		}{"1 MB", mb})
	}

	rows := make([][]string, 0)
	for _, entry := range sizes {
		data := make([]byte, entry.size)
		for i := range data {
			data[i] = 0x78 // "x" repeated
		}
		ct, err := cipher.Encrypt(data, cipher.Config{Key: &key, Group: 8})
		if err != nil {
			return err
		}
		jobs := []struct {
			op   string
			name string
			note string
			fn   func() error
		}{
			{"`encrypt` (Key Mode)", "encrypt", "Sponge AEAD", func() error {
				_, err := cipher.Encrypt(data, cipher.Config{Key: &key, Group: 8})
				return err
			}},
			{"`decrypt` (Key Mode)", "decrypt", "Sponge AEAD", func() error {
				_, err := cipher.Decrypt(ct, cipher.Config{Key: &key})
				return err
			}},
			{"`sinha_hash`", "sinha_hash", "Streaming sponge", func() error {
				_, err := hashing.Hash(data, 43, 0, true)
				return err
			}},
		}
		for _, job := range jobs {
			r, err := measure(job.fn, quick, job.name)
			if err != nil {
				return err
			}
			out[fmt.Sprintf("aead/%s/%s", job.op, entry.label)] = r
			rows = append(rows, []string{
				job.op,
				entry.label,
				fmtMs(r.MedianMS),
				fmtNumber(r.OpsPerSec, 0),
				mbps(entry.size, r.MedianMS),
				job.note,
			})
		}
	}
	table([]string{"Operation", "Data Size", "Median / Op", "Ops / Sec", "Throughput", "Notes"}, rows)
	return nil
}

func benchKDF(quick bool, out resultMap) error {
	fmt.Print("### 2. KDFs, Rolling Hash & Check Codes\n\n")
	rows := make([][]string, 0)

	r, err := measure(func() error {
		_, err := kdf.DeriveKey([]byte("password"), []byte("salt123456789012"), 8, 1)
		return err
	}, quick, "derive_key")
	if err != nil {
		return err
	}
	out["kdf/derive_key"] = r
	rows = append(rows, []string{
		"`derive_key` (ROMix)",
		"logn=8, passes=1",
		fmtMs(r.MedianMS),
		fmtNumber(r.OpsPerSec, 1),
		"Memory-hard KDF",
	})

	roller, err := hashing.NewSinhaRoll(nil, true)
	if err != nil {
		return err
	}
	r, err = measure(func() error {
		_, err := roller.Hash("benchmark-test-string")
		return err
	}, quick, "hash")
	if err != nil {
		return err
	}
	out["kdf/roll"] = r
	rows = append(rows, []string{
		"`SinhaRoll.hash`",
		"21-char string",
		fmtMs(r.MedianMS),
		fmtNumber(r.OpsPerSec, 0),
		"61-bit polynomial hash",
	})

	coded, err := encoding.WithCheck("\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86")
	if err != nil {
		return err
	}
	r, err = measure(func() error {
		_, _, err := encoding.CorrectCheck(coded)
		return err
	}, quick, "correct_check")
	if err != nil {
		return err
	}
	out["kdf/check"] = r
	rows = append(rows, []string{
		"`correct_check`",
		"GF(2^6)",
		fmtMs(r.MedianMS),
		fmtNumber(r.OpsPerSec, 0),
		"Single-error correction",
	})

	table([]string{"Operation", "Parameters", "Median / Op", "Ops / Sec", "Notes"}, rows)
	fmt.Print("> KDF uses `logn=8` so the benchmark stays fast; the production default is `logn=20`.\n\n")
	return nil
}

func benchRSA(quick bool, out resultMap) error {
	fmt.Print("### 3. RSA Public-Key Crypto (1024-bit, demo size)\n\n")
	pub, prv, err := rsa.GenerateKeypair(1024, true)
	if err != nil {
		return err
	}
	ct, err := rsa.EncryptPK("Hello RSA", pub, 8)
	if err != nil {
		return err
	}
	sig, err := rsa.Sign("Hello RSA", prv, 8)
	if err != nil {
		return err
	}
	jobs := []struct {
		label string
		name  string
		note  string
		fn    func() error
	}{
		{"`generate_keypair`", "generate_keypair", "Random prime search (high variance)", func() error {
			_, _, err := rsa.GenerateKeypair(1024, true)
			return err
		}},
		{"`encrypt_pk` (Hybrid)", "encrypt_pk", "OAEP + Sponge AEAD", func() error {
			_, err := rsa.EncryptPK("Hello RSA", pub, 8)
			return err
		}},
		{"`decrypt_pk` (Hybrid)", "decrypt_pk", "OAEP + Sponge AEAD", func() error {
			_, err := rsa.DecryptPK(ct, prv)
			return err
		}},
		{"`sign` (RSA-PSS)", "sign", "Signature generation", func() error {
			_, err := rsa.Sign("Hello RSA", prv, 8)
			return err
		}},
		{"`verify` (RSA-PSS)", "verify", "Signature verification", func() error {
			if !rsa.Verify("Hello RSA", sig, pub) {
				return fmt.Errorf("RSA signature failed to verify")
			}
			return nil
		}},
	}
	rows := make([][]string, 0, len(jobs))
	for _, job := range jobs {
		r, err := measure(job.fn, quick, job.name)
		if err != nil {
			return err
		}
		out["rsa/"+job.label] = r
		rows = append(rows, []string{
			job.label,
			fmtMs(r.MedianMS),
			fmtNumber(r.OpsPerSec, 1),
			job.note,
		})
	}
	table([]string{"Operation", "Median / Op", "Ops / Sec", "Notes"}, rows)
	return nil
}

func benchJWT(quick bool, out resultMap) error {
	fmt.Print("### 4. Sinhala-JWT\n\n")
	key, err := jwt.GenerateKey(nil)
	if err != nil {
		return err
	}
	claims := jwt.NewObject().Set("sub", "user-42").Set("role", "admin")
	rows := make([][]string, 0)

	modes := []struct {
		mode    string
		encNote string
		decNote string
	}{
		{"sign", "MAC authenticated", "MAC verified"},
		{"encrypt", "AEAD encrypted", "AEAD verified & decrypted"},
		{"nested", "Sign, then encrypt", "Decrypt, then verify"},
	}
	for _, m := range modes {
		for _, enc := range []string{"sinhala", "b64"} {
			tok, err := jwt.Encode(claims, key, jwt.EncodeOptions{Mode: m.mode, Encoding: enc})
			if err != nil {
				return err
			}
			e, err := measure(func() error {
				_, err := jwt.Encode(claims, key, jwt.EncodeOptions{Mode: m.mode, Encoding: enc})
				return err
			}, quick, "encode")
			if err != nil {
				return err
			}
			d, err := measure(func() error {
				_, err := jwt.Decode(tok, key)
				return err
			}, quick, "decode")
			if err != nil {
				return err
			}
			out[fmt.Sprintf("jwt/encode/%s/%s", m.mode, enc)] = e
			out[fmt.Sprintf("jwt/decode/%s/%s", m.mode, enc)] = d
			label := strings.ToUpper(m.mode[:1]) + m.mode[1:] + " / " + enc
			rows = append(rows, []string{
				"`jwt.Encode`",
				label,
				fmtMs(e.MedianMS),
				fmtNumber(e.OpsPerSec, 0),
				fmt.Sprintf("%d chars; %s", len([]rune(tok)), m.encNote),
			})
			rows = append(rows, []string{
				"`jwt.Decode`",
				label,
				fmtMs(d.MedianMS),
				fmtNumber(d.OpsPerSec, 0),
				m.decNote,
			})
		}
	}

	tok, err := jwt.Encode(claims, key, jwt.EncodeOptions{Encoding: "sinhala"})
	if err != nil {
		return err
	}
	r, err := measure(func() error {
		_, err := jwt.Recode(tok, "b64")
		return err
	}, quick, "recode")
	if err != nil {
		return err
	}
	out["jwt/recode"] = r
	rows = append(rows, []string{
		"`jwt.Recode`",
		"Sinhala \u2192 ASCII",
		fmtMs(r.MedianMS),
		fmtNumber(r.OpsPerSec, 0),
		"No key needed",
	})

	issuerName := "bench"
	audience := "web"
	issuer, err := jwt.NewSinhaJWT(key, &jwt.JWTOptions{Issuer: &issuerName, Audience: &audience})
	if err != nil {
		return err
	}
	pair, err := issuer.IssuePair("user-42", nil)
	if err != nil {
		return err
	}
	v, err := measure(func() error {
		_, err := issuer.Verify(pair.Access)
		return err
	}, quick, "verify")
	if err != nil {
		return err
	}
	out["jwt/verify_full"] = v
	rows = append(rows, []string{
		"`SinhaJWT.Verify`",
		"iss + aud",
		fmtMs(v.MedianMS),
		fmtNumber(v.OpsPerSec, 0),
		"Full policy check",
	})
	table([]string{"Operation", "Mode / Encoding", "Median / Op", "Ops / Sec", "Notes"}, rows)
	return nil
}

// --------------------------------------------------------------------------
func parseArgs(argv []string) (runOptions, bool, error) {
	opts := runOptions{}
	addOnly := func(values []string) error {
		for _, value := range values {
			valid := false
			for _, s := range sections {
				if s == value {
					valid = true
					break
				}
			}
			if !valid {
				quoted := make([]string, len(sections))
				for i, s := range sections {
					quoted[i] = "'" + s + "'"
				}
				return fmt.Errorf("argument --only: invalid choice: '%s' (choose from %s)", value, strings.Join(quoted, ", "))
			}
		}
		opts.only = append(opts.only, values...)
		return nil
	}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--quick":
			opts.quick = true
		case arg == "--json":
			if i+1 >= len(argv) {
				return opts, false, fmt.Errorf("argument --json: expected one argument")
			}
			i++
			opts.json = argv[i]
		case strings.HasPrefix(arg, "--json="):
			opts.json = strings.TrimPrefix(arg, "--json=")
		case arg == "--only":
			values := []string{}
			for i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
				values = append(values, argv[i])
			}
			if len(values) == 0 {
				return opts, false, fmt.Errorf("argument --only: expected at least one argument")
			}
			if err := addOnly(values); err != nil {
				return opts, false, err
			}
		case strings.HasPrefix(arg, "--only="):
			if err := addOnly([]string{strings.TrimPrefix(arg, "--only=")}); err != nil {
				return opts, false, err
			}
		case arg == "-h" || arg == "--help":
			return opts, true, nil
		default:
			return opts, false, fmt.Errorf("unrecognized arguments: %s", arg)
		}
	}
	return opts, false, nil
}

func wanted(opts runOptions, name string) bool {
	if len(opts.only) == 0 {
		return true
	}
	for _, s := range opts.only {
		if s == name {
			return true
		}
	}
	return false
}

func main() {
	opts, help, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if help {
		fmt.Println("usage: benchmark [-h] [--quick] [--only {aead,kdf,rsa,jwt} [{aead,kdf,rsa,jwt} ...]] [--json FILE]")
		return
	}

	info := getSystemInfo()
	fmt.Print("## ⚡ Sinha Benchmark Results\n\n")
	fmt.Printf("- **Sinha:** %s\n", info.Sinha)
	fmt.Printf("- **Platform:** %s\n", info.Platform)
	fmt.Printf("- **Go:** %s\n", info.Go)
	fmt.Printf("- **Processor:** %s\n", info.CPU)
	mode := "full"
	if opts.quick {
		mode = "quick"
	}
	fmt.Printf("- **Mode:** %s\n\n", mode)

	results := resultMap{}
	failures := 0
	started := time.Now()
	sectionRunners := []struct {
		name string
		fn   func(bool, resultMap) error
	}{
		{"aead", benchAEAD},
		{"kdf", benchKDF},
		{"rsa", benchRSA},
		{"jwt", benchJWT},
	}
	for _, section := range sectionRunners {
		if !wanted(opts, section.name) {
			continue
		}
		if err := section.fn(opts.quick, results); err != nil {
			// Keep going: one broken section must not hide the rest.
			failures++
			fmt.Printf("> ⚠️ Section `%s` failed: `%v`\n\n", section.name, err)
			fmt.Fprintf(os.Stderr, "section %s failed: %v\n", section.name, err)
		}
	}

	elapsed := time.Since(started).Seconds()
	fmt.Printf("> *Measured with `time.Now()` in Go (median of several samples). Results vary by hardware. Total benchmark time: %.0f s.*\n", elapsed)

	if opts.json != "" {
		payload := struct {
			System  systemInfo `json:"system"`
			Results resultMap  `json:"results"`
		}{System: info, Results: results}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: encoding JSON: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(opts.json, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "error: writing %s: %v\n", opts.json, err)
			os.Exit(1)
		}
	}
	if failures > 0 {
		os.Exit(1)
	}
}
