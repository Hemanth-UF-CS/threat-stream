package sigma

import (
	"fmt"
	"path"
	"strings"
)

// node is a compiled condition expression.
type node interface {
	eval(sel func(string) bool) bool
}

type andNode struct{ l, r node }
type orNode struct{ l, r node }
type notNode struct{ x node }
type selNode struct{ name string }

// ofNode is "1 of pattern" / "all of pattern" over a fixed list of names.
type ofNode struct {
	all   bool
	names []string
}

func (n andNode) eval(s func(string) bool) bool { return n.l.eval(s) && n.r.eval(s) }
func (n orNode) eval(s func(string) bool) bool  { return n.l.eval(s) || n.r.eval(s) }
func (n notNode) eval(s func(string) bool) bool { return !n.x.eval(s) }
func (n selNode) eval(s func(string) bool) bool { return s(n.name) }
func (n ofNode) eval(s func(string) bool) bool {
	for _, name := range n.names {
		m := s(name)
		if n.all && !m {
			return false
		}
		if !n.all && m {
			return true
		}
	}
	return n.all && len(n.names) > 0
}

// Grammar (lowest to highest precedence):
//
//	expr   := term ("or" term)*
//	term   := factor ("and" factor)*
//	factor := "not" factor | "(" expr ")" | quant | IDENT
//	quant  := ("1"|"all") "of" (IDENT_PATTERN | "them")
type parser struct {
	toks  []string
	pos   int
	names []string
}

func parseCondition(s string, names []string) (node, error) {
	p := &parser{toks: tokenize(s), names: names}
	n, err := p.expr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q", p.toks[p.pos])
	}
	return n, nil
}

func tokenize(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	return strings.Fields(s)
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *parser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *parser) expr() (node, error) {
	l, err := p.term()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		r, err := p.term()
		if err != nil {
			return nil, err
		}
		l = orNode{l, r}
	}
	return l, nil
}

func (p *parser) term() (node, error) {
	l, err := p.factor()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		r, err := p.factor()
		if err != nil {
			return nil, err
		}
		l = andNode{l, r}
	}
	return l, nil
}

func (p *parser) factor() (node, error) {
	t := p.next()
	switch {
	case t == "":
		return nil, fmt.Errorf("unexpected end of condition")
	case strings.EqualFold(t, "not"):
		x, err := p.factor()
		if err != nil {
			return nil, err
		}
		return notNode{x}, nil
	case t == "(":
		n, err := p.expr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("missing )")
		}
		return n, nil
	case t == "1" || strings.EqualFold(t, "all") || strings.EqualFold(t, "any"):
		if !strings.EqualFold(p.next(), "of") {
			return nil, fmt.Errorf("expected 'of' after %q", t)
		}
		pat := p.next()
		if pat == "" {
			return nil, fmt.Errorf("missing pattern after 'of'")
		}
		var matched []string
		for _, n := range p.names {
			if strings.EqualFold(pat, "them") {
				if !strings.HasPrefix(n, "_") {
					matched = append(matched, n)
				}
				continue
			}
			if ok, _ := path.Match(pat, n); ok {
				matched = append(matched, n)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("pattern %q matches no selection", pat)
		}
		return ofNode{all: strings.EqualFold(t, "all"), names: matched}, nil
	case t == ")" || strings.EqualFold(t, "and") || strings.EqualFold(t, "or"):
		return nil, fmt.Errorf("unexpected %q", t)
	}
	for _, n := range p.names {
		if n == t {
			return selNode{t}, nil
		}
	}
	return nil, fmt.Errorf("unknown selection %q", t)
}
