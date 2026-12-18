package main

import (
	"fmt"
	"strconv"
	"strings"
)

// optionSpec describes one command-line option. Names includes aliases such
// as "-p" and "--password" (without the leading "--name=value" form, which is
// handled by the parser).
type optionSpec struct {
	names    []string
	dest     string
	hasValue bool
	multi    bool
}

type parsedArgs struct {
	values    map[string]string
	present   map[string]bool
	multi     map[string][]string
	boolFlags map[string]bool
	pos       []string
}

func (p *parsedArgs) has(dest string) bool {
	if p == nil {
		return false
	}
	return p.present[dest]
}

func (p *parsedArgs) str(dest, def string) string {
	if p == nil || !p.present[dest] {
		return def
	}
	return p.values[dest]
}

func (p *parsedArgs) raw(dest string) (string, bool) {
	if p == nil || !p.present[dest] {
		return "", false
	}
	return p.values[dest], true
}

func (p *parsedArgs) boolean(dest string) bool {
	if p == nil {
		return false
	}
	return p.boolFlags[dest]
}

func (p *parsedArgs) intVal(dest string, def int) (int, error) {
	if p == nil || !p.present[dest] {
		return def, nil
	}
	raw := p.values[dest]
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, usageErrorf("argument --%s: invalid int value: %q", dest, raw)
	}
	return n, nil
}

func (p *parsedArgs) floatVal(dest string, def float64) (float64, error) {
	if p == nil || !p.present[dest] {
		return def, nil
	}
	raw := p.values[dest]
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, usageErrorf("argument --%s: invalid float value: %q", dest, raw)
	}
	return f, nil
}

type usageError struct {
	msg string
}

func (e *usageError) Error() string { return e.msg }

func usageErrorf(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

type helpRequest struct {
	topic string
}

func (e *helpRequest) Error() string { return "help" }

func parseArgs(args []string, specs []optionSpec) (*parsedArgs, error) {
	p := &parsedArgs{
		values:    map[string]string{},
		present:   map[string]bool{},
		multi:     map[string][]string{},
		boolFlags: map[string]bool{},
	}
	lookup := map[string]*optionSpec{}
	for i := range specs {
		for _, name := range specs[i].names {
			lookup[name] = &specs[i]
			if specs[i].dest == "" {
				specs[i].dest = strings.TrimLeft(name, "-")
			}
		}
	}
	positionalOnly := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if positionalOnly {
			p.pos = append(p.pos, arg)
			continue
		}
		if arg == "--" {
			positionalOnly = true
			continue
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			p.pos = append(p.pos, arg)
			continue
		}
		if arg == "-h" || arg == "--help" {
			return p, &helpRequest{}
		}
		name := arg
		val := ""
		hasEq := false
		if strings.HasPrefix(arg, "--") {
			if idx := strings.IndexByte(arg, '='); idx >= 0 {
				name = arg[:idx]
				val = arg[idx+1:]
				hasEq = true
			}
		}
		spec, ok := lookup[name]
		if !ok {
			return p, usageErrorf("unrecognized arguments: %s", arg)
		}
		if !spec.hasValue {
			if hasEq {
				return p, usageErrorf("argument %s: ignored explicit argument %q", name, val)
			}
			p.boolFlags[spec.dest] = true
			p.present[spec.dest] = true
			continue
		}
		if !hasEq {
			if i+1 >= len(args) {
				return p, usageErrorf("argument %s: expected one argument", name)
			}
			i++
			val = args[i]
		}
		if spec.multi {
			p.multi[spec.dest] = append(p.multi[spec.dest], val)
		}
		p.values[spec.dest] = val
		p.present[spec.dest] = true
	}
	return p, nil
}

func boolSpec(dest string, names ...string) optionSpec {
	return optionSpec{dest: dest, names: names, hasValue: false}
}

func valueSpec(dest string, names ...string) optionSpec {
	return optionSpec{dest: dest, names: names, hasValue: true}
}

func multiSpec(dest string, names ...string) optionSpec {
	return optionSpec{dest: dest, names: names, hasValue: true, multi: true}
}
