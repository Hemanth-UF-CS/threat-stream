package sigma

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Getter abstracts the event so the matcher has no dependency on its shape.
type Getter interface {
	Get(field string) (string, bool)
}

type matcher interface {
	match(g Getter) bool
}

// allOf: every field condition must hold (a selection map).
type allOf []matcher

// anyOf: at least one must hold (a list of maps, or a value list).
type anyOf []matcher

func (a allOf) match(g Getter) bool {
	for _, m := range a {
		if !m.match(g) {
			return false
		}
	}
	return true
}

func (a anyOf) match(g Getter) bool {
	for _, m := range a {
		if m.match(g) {
			return true
		}
	}
	return false
}

// fieldCond tests one field against one or more values.
type fieldCond struct {
	field  string
	all    bool // |all: every value must match
	exists *bool
	isNull bool
	preds  []func(string) bool
}

func (f fieldCond) match(g Getter) bool {
	v, ok := g.Get(f.field)
	if f.exists != nil {
		return ok == *f.exists
	}
	if f.isNull {
		return !ok || v == ""
	}
	if !ok {
		return false
	}
	for _, p := range f.preds {
		m := p(v)
		if f.all && !m {
			return false
		}
		if !f.all && m {
			return true
		}
	}
	return f.all && len(f.preds) > 0
}

// keywords: any value appears (case-insensitive substring) in any field.
// Getter has no iteration, so keyword search runs over a set of common
// message fields.
type keywords []string

var keywordFields = []string{"message", "CommandLine", "Image", "ScriptBlockText", "query", "eventName", "url"}

func (k keywords) match(g Getter) bool {
	for _, f := range keywordFields {
		v, ok := g.Get(f)
		if !ok {
			continue
		}
		lv := strings.ToLower(v)
		for _, w := range k {
			if strings.Contains(lv, w) {
				return true
			}
		}
	}
	return false
}

func compileSelection(def any) (matcher, error) {
	switch d := def.(type) {
	case map[string]any:
		return compileMap(d)
	case []any:
		if len(d) == 0 {
			return nil, fmt.Errorf("empty selection list")
		}
		if _, isMap := d[0].(map[string]any); isMap {
			var out anyOf
			for _, x := range d {
				m, ok := x.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("mixed list in selection")
				}
				c, err := compileMap(m)
				if err != nil {
					return nil, err
				}
				out = append(out, c)
			}
			return out, nil
		}
		var kw keywords
		for _, x := range d {
			kw = append(kw, strings.ToLower(fmt.Sprint(x)))
		}
		return kw, nil
	}
	return nil, fmt.Errorf("selection must be a map or list, got %T", def)
}

func compileMap(m map[string]any) (matcher, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic evaluation order
	var out allOf
	for _, key := range keys {
		fc, err := compileField(key, m[key])
		if err != nil {
			return nil, err
		}
		out = append(out, fc)
	}
	return out, nil
}

func compileField(key string, raw any) (matcher, error) {
	parts := strings.Split(key, "|")
	fc := fieldCond{field: parts[0]}
	mods := parts[1:]
	var values []any
	switch v := raw.(type) {
	case []any:
		values = v
	default:
		values = []any{v}
	}

	op := "eq"
	windash := false
	for _, mod := range mods {
		switch mod {
		case "contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte":
			if op != "eq" {
				return nil, fmt.Errorf("%w: combined modifiers %v", ErrUnsupported, mods)
			}
			op = mod
		case "all":
			fc.all = true
		case "exists":
			b, ok := raw.(bool)
			if !ok {
				return nil, fmt.Errorf("|exists needs true or false")
			}
			fc.exists = &b
			return fc, nil
		case "windash":
			windash = true
		case "i", "cased":
			// case handling below is insensitive by default
		default:
			return nil, fmt.Errorf("%w: modifier %q", ErrUnsupported, mod)
		}
	}

	for _, v := range values {
		if v == nil {
			if len(values) == 1 {
				fc.isNull = true
				return fc, nil
			}
			continue
		}
		variants := []string{fmt.Sprint(v)}
		if windash {
			variants = windashVariants(variants[0])
		}
		var group []func(string) bool
		for _, s := range variants {
			p, err := predicate(op, s)
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", fc.field, err)
			}
			group = append(group, p)
		}
		if len(group) == 1 {
			fc.preds = append(fc.preds, group[0])
			continue
		}
		// variants of one value are alternatives even under |all
		fc.preds = append(fc.preds, func(v string) bool {
			for _, p := range group {
				if p(v) {
					return true
				}
			}
			return false
		})
	}
	return fc, nil
}

func predicate(op, s string) (func(string) bool, error) {
	ls := strings.ToLower(s)
	switch op {
	case "contains":
		return wildcardOr(ls, func(v string) bool { return strings.Contains(v, ls) }, "*"+ls+"*"), nil
	case "startswith":
		return wildcardOr(ls, func(v string) bool { return strings.HasPrefix(v, ls) }, ls+"*"), nil
	case "endswith":
		return wildcardOr(ls, func(v string) bool { return strings.HasSuffix(v, ls) }, "*"+ls), nil
	case "re":
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, err
		}
		return re.MatchString, nil
	case "cidr":
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		return func(v string) bool {
			a, err := netip.ParseAddr(v)
			return err == nil && pfx.Contains(a.Unmap())
		}, nil
	case "gt", "gte", "lt", "lte":
		want, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf("numeric modifier needs a number, got %q", s)
		}
		return func(v string) bool {
			got, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return false
			}
			switch op {
			case "gt":
				return got > want
			case "gte":
				return got >= want
			case "lt":
				return got < want
			}
			return got <= want
		}, nil
	}
	// equality, with Sigma wildcards
	if strings.ContainsAny(ls, "*?") {
		g := compileGlob(ls)
		return func(v string) bool { return g(strings.ToLower(v)) }, nil
	}
	return func(v string) bool { return strings.EqualFold(v, s) }, nil
}

// wildcardOr uses a plain string op unless the value itself has wildcards,
// in which case it builds the equivalent glob.
func wildcardOr(ls string, plain func(string) bool, glob string) func(string) bool {
	if strings.ContainsAny(ls, "*?") {
		g := compileGlob(glob)
		return func(v string) bool { return g(strings.ToLower(v)) }
	}
	return func(v string) bool { return plain(strings.ToLower(v)) }
}

// compileGlob turns a Sigma wildcard pattern into an anchored regex. Escaped
// \* and \? are literal.
func compileGlob(p string) func(string) bool {
	var b strings.Builder
	b.WriteString("(?s)^")
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p) && (p[i+1] == '*' || p[i+1] == '?'):
			b.WriteString(regexp.QuoteMeta(string(p[i+1])))
			i++
		case c == '*':
			b.WriteString(".*")
		case c == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re := regexp.MustCompile(b.String())
	return re.MatchString
}

// Match evaluates a (non-correlation) rule against an event.
func (r *Rule) Match(g Getter) bool {
	if r.cond == nil {
		return false
	}
	cache := make(map[string]bool, len(r.sels))
	return r.cond.eval(func(name string) bool {
		if v, ok := cache[name]; ok {
			return v
		}
		v := r.sels[name].match(g)
		cache[name] = v
		return v
	})
}

// windashVariants implements the windash modifier: Windows tools accept "/"
// and several Unicode dashes where "-" is written, so every "-" is replaced
// by each alternative in turn.
func windashVariants(s string) []string {
	if !strings.Contains(s, "-") {
		return []string{s}
	}
	alts := []string{"-", "/", "\u2013", "\u2014", "\u2015"}
	out := make([]string, 0, len(alts))
	for _, a := range alts {
		out = append(out, strings.ReplaceAll(s, "-", a))
	}
	return out
}
