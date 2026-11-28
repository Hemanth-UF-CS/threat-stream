package sigma

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Source describes an event's logsource in Sigma terms.
type Source struct {
	Category, Product, Service string
}

// Engine holds compiled detection rules indexed by logsource so each event
// is only tested against rules that can apply to it.
type Engine struct {
	rules        []*Rule
	correlations []*Rule
	byKey        map[string]*Rule
	// referenced marks base rules used by a correlation; they feed the
	// correlator and do not alert alone unless generate: true.
	referenced map[string]bool
	index      map[string][]*Rule // "category|product|service" with "" wildcards
}

func NewEngine(rules []*Rule) (*Engine, error) {
	e := &Engine{byKey: map[string]*Rule{}, referenced: map[string]bool{}, index: map[string][]*Rule{}}
	for _, r := range rules {
		if _, dup := e.byKey[r.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %s", r.ID)
		}
		e.byKey[r.ID] = r
		if r.Name != "" {
			e.byKey[r.Name] = r
		}
		if r.IsCorrelation() {
			e.correlations = append(e.correlations, r)
			continue
		}
		e.rules = append(e.rules, r)
		k := strings.ToLower(r.LogSource.Category + "|" + r.LogSource.Product + "|" + r.LogSource.Service)
		e.index[k] = append(e.index[k], r)
	}
	for _, c := range e.correlations {
		for _, ref := range c.Correlation.Rules {
			base, ok := e.byKey[ref]
			if !ok {
				return nil, fmt.Errorf("correlation %q references unknown rule %q", c.Title, ref)
			}
			if base.ID == c.ID {
				return nil, fmt.Errorf("correlation %q references itself", c.Title)
			}
			e.referenced[base.ID] = true
		}
	}
	if err := e.checkCycles(); err != nil {
		return nil, err
	}
	return e, nil
}

// checkCycles rejects correlation chains that loop (a -> b -> a).
func (e *Engine) checkCycles() error {
	state := map[string]int{} // 1 visiting, 2 done
	var visit func(r *Rule) error
	visit = func(r *Rule) error {
		switch state[r.ID] {
		case 1:
			return fmt.Errorf("correlation cycle through %q", r.Title)
		case 2:
			return nil
		}
		state[r.ID] = 1
		if r.IsCorrelation() {
			for _, ref := range r.Correlation.Rules {
				if err := visit(e.byKey[ref]); err != nil {
					return err
				}
			}
		}
		state[r.ID] = 2
		return nil
	}
	for _, c := range e.correlations {
		if err := visit(c); err != nil {
			return err
		}
	}
	return nil
}

// LoadDir parses every .yml/.yaml file under dir.
func LoadDir(dir string) ([]*Rule, error) {
	var out []*Rule
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if ext := filepath.Ext(p); ext != ".yml" && ext != ".yaml" {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // operator-supplied rule directory
		if err != nil {
			return err
		}
		rs, err := ParseRules(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, rs...)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, err
}

func (e *Engine) Rules() []*Rule        { return e.rules }
func (e *Engine) Correlations() []*Rule { return e.correlations }
func (e *Engine) Rule(key string) *Rule { return e.byKey[key] }

// Alerts reports whether a rule raises alerts by itself. Rules referenced by
// a correlation (base rules and chained correlations) only feed it, unless
// they set generate: true.
func (e *Engine) Alerts(r *Rule) bool {
	if r.Generate != nil {
		return *r.Generate
	}
	return !e.referenced[r.ID]
}

// candidates returns rules whose logsource fields are either unset or equal
// to the event's.
func (e *Engine) candidates(s Source) []*Rule {
	c, p, sv := strings.ToLower(s.Category), strings.ToLower(s.Product), strings.ToLower(s.Service)
	var out []*Rule
	seen := map[string]bool{}
	for _, cat := range []string{c, ""} {
		for _, prod := range []string{p, ""} {
			for _, svc := range []string{sv, ""} {
				k := cat + "|" + prod + "|" + svc
				if seen[k] { // an empty event field makes combinations repeat
					continue
				}
				seen[k] = true
				out = append(out, e.index[k]...)
			}
		}
	}
	return out
}

// Match returns every base rule that matches the event.
func (e *Engine) Match(s Source, g Getter) []*Rule {
	var hits []*Rule
	for _, r := range e.candidates(s) {
		if r.Match(g) {
			hits = append(hits, r)
		}
	}
	return hits
}
