package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/Ishanoshada/Sinha-GoLang/core"
	"github.com/Ishanoshada/Sinha-GoLang/jwt"
)

var stdinReader = bufio.NewReader(os.Stdin)

func formatBool(v bool) string {
	if v {
		return "True"
	}
	return "False"
}

func boolPtr(v bool) *bool { return &v }

func stringPtr(v string) *string { return &v }

func validatePath(path, label string) error {
	if strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("Invalid %s: contains null byte", label)
	}
	return nil
}

func isRegularFile(path string) bool {
	if strings.ContainsRune(path, '\x00') {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// readInput mirrors sinha.cli._read_input. It returns either string or []byte.
func readInput(text *string, filePath *string, binary bool, forceText bool, fileBinary *bool) (any, error) {
	if text != nil && filePath != nil {
		return nil, fmt.Errorf("Provide either positional text or --file, not both")
	}
	readBytes := binary
	if fileBinary != nil {
		readBytes = *fileBinary
	}
	readFile := func(path string, label string) (any, error) {
		if err := validatePath(path, label); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if readBytes {
			return data, nil
		}
		return core.DecodeUTF8Strict(data)
	}
	if filePath != nil {
		return readFile(*filePath, "file path")
	}
	if text != nil {
		if !forceText && !strings.ContainsRune(*text, '\x00') && isRegularFile(*text) {
			return readFile(*text, "file path")
		}
		if binary {
			return []byte(*text), nil
		}
		return *text, nil
	}
	if binary {
		return io.ReadAll(stdinReader)
	}
	data, err := io.ReadAll(stdinReader)
	if err != nil {
		return nil, err
	}
	return core.DecodeUTF8Strict(data)
}

func readAllStdin() ([]byte, error) {
	return io.ReadAll(stdinReader)
}

func readLineRawStdin() (string, error) {
	line, err := stdinReader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if err == io.EOF && line == "" {
		return "", nil
	}
	return line, nil
}

func promptLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	return readLineRawStdin()
}

func resolvePassword(p *parsedArgs) (*string, error) {
	if v, ok := p.raw("password"); ok {
		return &v, nil
	}
	if envVar := p.str("password_env", ""); envVar != "" {
		value, ok := os.LookupEnv(envVar)
		if !ok {
			return nil, fmt.Errorf("Environment variable %s is not set", jwt.PyRepr(envVar))
		}
		return &value, nil
	}
	if p.boolean("prompt_password") {
		value, err := promptLine("Password: ")
		if err != nil {
			return nil, err
		}
		return &value, nil
	}
	return nil, nil
}

func resolveCipherKey(p *parsedArgs) (*string, error) {
	if v, ok := p.raw("key"); ok {
		return &v, nil
	}
	if kf, ok := p.raw("key_file"); ok {
		if err := validatePath(kf, "key file path"); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(kf)
		if err != nil {
			return nil, err
		}
		text := strings.TrimSpace(string(data))
		return &text, nil
	}
	return nil, nil
}

func writeOutput(output any, outPath *string) error {
	if outPath != nil {
		if err := validatePath(*outPath, "output path"); err != nil {
			return err
		}
	}
	switch v := output.(type) {
	case []byte:
		if outPath != nil {
			return os.WriteFile(*outPath, v, 0o666)
		}
		_, err := os.Stdout.Write(v)
		return err
	case string:
		if outPath != nil {
			return os.WriteFile(*outPath, []byte(v), 0o666)
		}
		_, err := fmt.Fprintln(os.Stdout, v)
		return err
	default:
		return fmt.Errorf("unsupported output type %T", output)
	}
}

func loadTextArg(value *string, label string) (string, error) {
	if value == nil {
		return "", fmt.Errorf("--%s is required", label)
	}
	v := *value
	if !strings.ContainsRune(v, '\x00') && isRegularFile(v) {
		data, err := os.ReadFile(v)
		if err != nil {
			return "", err
		}
		text, err := core.DecodeUTF8Strict(data)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(text), nil
	}
	return strings.TrimSpace(v), nil
}

func ensureWritable(path string, force bool) error {
	if err := validatePath(path, "output path"); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("%s already exists (use --force to overwrite)", path)
	}
	return nil
}

func writeKeyFile(path, text string, secret, force bool) error {
	if err := ensureWritable(path, force); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if secret {
		mode = 0o600
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func jsonScalar(v any) (string, bool, error) {
	switch b := v.(type) {
	case bool:
		if b {
			return "true", true, nil
		}
		return "false", true, nil
	case nil:
		return "null", true, nil
	}
	switch v.(type) {
	case string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, *big.Int, big.Int:
		b, err := jwt.JSONDumps(v)
		if err != nil {
			return "", true, err
		}
		return string(b), true, nil
	}
	return "", false, nil
}

func jsonKey(k string) (string, error) {
	b, err := jwt.JSONDumps(k)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func prettyJSONAt(value any, depth int) (string, error) {
	if scalar, ok, err := jsonScalar(value); ok {
		return scalar, err
	}
	indent := func(n int) string { return strings.Repeat("  ", n) }
	switch v := value.(type) {
	case *jwt.Object:
		if v == nil {
			return "null", nil
		}
		items := v.Items()
		if len(items) == 0 {
			return "{}", nil
		}
		var b strings.Builder
		b.WriteString("{\n")
		for i, item := range items {
			key, err := jsonKey(item.Key)
			if err != nil {
				return "", err
			}
			val, err := prettyJSONAt(item.Value, depth+1)
			if err != nil {
				return "", err
			}
			b.WriteString(indent(depth + 1))
			b.WriteString(key)
			b.WriteString(": ")
			b.WriteString(val)
			if i < len(items)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(indent(depth))
		b.WriteByte('}')
		return b.String(), nil
	case jwt.Object:
		return prettyJSONAt(&v, depth)
	case []any:
		return prettyJSONSlice(reflectSlice(v), depth)
	case []string:
		arr := make([]any, len(v))
		for i := range v {
			arr[i] = v[i]
		}
		return prettyJSONSlice(arr, depth)
	case []int:
		arr := make([]any, len(v))
		for i := range v {
			arr[i] = v[i]
		}
		return prettyJSONSlice(arr, depth)
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		obj := jwt.NewObject()
		for _, k := range keys {
			obj.Set(k, v[k])
		}
		return prettyJSONAt(obj, depth)
	case map[string]string:
		m := make(map[string]any, len(v))
		for k, val := range v {
			m[k] = val
		}
		return prettyJSONAt(m, depth)
	}
	// Fall back to a compact Python-compatible JSON representation for
	// less common scalar-like values.
	b, err := jwt.JSONDumps(value)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func reflectSlice(v []any) []any { return v }

func prettyJSONSlice(items []any, depth int) (string, error) {
	if len(items) == 0 {
		return "[]", nil
	}
	indent := func(n int) string { return strings.Repeat("  ", n) }
	var b strings.Builder
	b.WriteString("[\n")
	for i, item := range items {
		val, err := prettyJSONAt(item, depth+1)
		if err != nil {
			return "", err
		}
		b.WriteString(indent(depth + 1))
		b.WriteString(val)
		if i < len(items)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString(indent(depth))
	b.WriteByte(']')
	return b.String(), nil
}

func prettyJSON(value any) (string, error) {
	return prettyJSONAt(value, 0)
}

func safeTerminalText(text string) string {
	var b strings.Builder
	for _, ch := range text {
		if ch == '\n' || ch == '\u200c' || ch == '\u200d' || unicode.IsPrint(ch) {
			b.WriteRune(ch)
			continue
		}
		if ch <= 0xFFFF {
			fmt.Fprintf(&b, "\\u%04x", ch)
		} else {
			fmt.Fprintf(&b, "\\U%08x", ch)
		}
	}
	return b.String()
}

func dump(value any, w io.Writer) error {
	text, err := prettyJSON(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, safeTerminalText(text))
	return err
}

func dumpStdout(value any) error {
	return dump(value, os.Stdout)
}

func enumValue(dest, value string, allowed ...string) error {
	for _, a := range allowed {
		if value == a {
			return nil
		}
	}
	return usageErrorf("argument --%s: invalid choice: %q", dest, value)
}

// Keep encoding/json linked for callers/tests that inspect JSON numbers.
var _ = json.Marshal
