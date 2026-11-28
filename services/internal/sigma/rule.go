// Package sigma compiles Sigma detection rules (https://sigmahq.io) into
// matchers and evaluates them against events.
//
// Supported: logsource category/product/service; selections as maps (AND),
// lists of maps (OR) and keyword lists; value lists (OR); wildcards * and ?;
// null; modifiers contains, startswith, endswith, all, re, cidr, gt, gte, lt,
// lte, exists; conditions with and/or/not, parentheses, "1 of x*",
// "all of x*", "1 of them", "all of them". Correlation rules (event_count,
// value_count, temporal) are parsed here and evaluated by package correlate.
//
// Unsupported modifiers (base64offset, windash, expand, ...) make the rule
// fail to compile with a clear error instead of silently never matching.
package sigma

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type LogSource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

type Correlation struct {
	Type     string         `yaml:"type"` // event_count | value_count | temporal
	Rules    []string       `yaml:"rules"`
	GroupBy  []string       `yaml:"group-by"`
	Timespan string         `yaml:"timespan"`
	Cond     map[string]any `yaml:"condition"`
	Ordered  bool           `yaml:"ordered"`

	Window    time.Duration `yaml:"-"`
	Field     string        `yaml:"-"` // value_count: field whose distinct values are counted
	Op        string        `yaml:"-"` // gt gte lt lte eq
	Threshold int           `yaml:"-"`
}

type Rule struct {
	Title          string         `yaml:"title"`
	ID             string         `yaml:"id"`
	Name           string         `yaml:"name"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	Author         string         `yaml:"author"`
	LogSource      LogSource      `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	Level          string         `yaml:"level"`
	Tags           []string       `yaml:"tags"`
	FalsePositives []string       `yaml:"falsepositives"`
	Correlation    *Correlation   `yaml:"correlation"`
	// Generate marks a base rule that only feeds correlations and should not
	// raise alerts on its own (Sigma "generate: false" semantics inverted:
	// default for referenced rules in our loader is to not alert).
	Generate *bool `yaml:"generate"`

	cond  node
	sels  map[string]matcher
	order []string
}

// Techniques returns ATT&CK technique ids from tags like attack.t1110.003.
func (r *Rule) Techniques() []string {
	var out []string
	for _, t := range r.Tags {
		t = strings.ToLower(t)
		if strings.HasPrefix(t, "attack.t") {
			out = append(out, strings.ToUpper(strings.TrimPrefix(t, "attack.")))
		}
	}
	return out
}

// Tactics returns ATT&CK tactic names from tags like attack.credential_access.
func (r *Rule) Tactics() []string {
	var out []string
	for _, t := range r.Tags {
		t = strings.ToLower(t)
		if strings.HasPrefix(t, "attack.") && !strings.HasPrefix(t, "attack.t") && !strings.HasPrefix(t, "attack.g") &&
			!strings.HasPrefix(t, "attack.s") {
			out = append(out, strings.ReplaceAll(strings.TrimPrefix(t, "attack."), "-", "_"))
		}
	}
	return out
}

func (r *Rule) IsCorrelation() bool { return r.Correlation != nil }

// Key is how correlations reference a rule: by name if set, else id.
func (r *Rule) Key() string {
	if r.Name != "" {
		return r.Name
	}
	return r.ID
}

var ErrUnsupported = errors.New("unsupported sigma feature")

// ParseRules reads one or more YAML documents (separated by ---).
func ParseRules(b []byte) ([]*Rule, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	var out []*Rule
	for {
		var r Rule
		err := dec.Decode(&r)
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		if r.Title == "" && r.Detection == nil && r.Correlation == nil {
			continue
		}
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Title, err)
		}
		out = append(out, &r)
	}
	return out, nil
}

func (r *Rule) compile() error {
	if r.ID == "" {
		return errors.New("id is required")
	}
	if r.Level == "" {
		r.Level = "medium"
	}
	if r.Correlation != nil {
		return r.Correlation.compile()
	}
	if r.Detection == nil {
		return errors.New("detection is required")
	}
	condRaw, ok := r.Detection["condition"]
	if !ok {
		return errors.New("detection.condition is required")
	}
	condStr, ok := condRaw.(string)
	if !ok {
		// a list of conditions means OR
		list, isList := condRaw.([]any)
		if !isList {
			return errors.New("condition must be a string or list")
		}
		parts := make([]string, len(list))
		for i, c := range list {
			parts[i] = "(" + fmt.Sprint(c) + ")"
		}
		condStr = strings.Join(parts, " or ")
	}
	r.sels = map[string]matcher{}
	for name, def := range r.Detection {
		if name == "condition" || name == "timeframe" {
			continue
		}
		m, err := compileSelection(def)
		if err != nil {
			return fmt.Errorf("selection %q: %w", name, err)
		}
		r.sels[name] = m
		r.order = append(r.order, name)
	}
	sort.Strings(r.order)
	n, err := parseCondition(condStr, r.order)
	if err != nil {
		return fmt.Errorf("condition %q: %w", condStr, err)
	}
	r.cond = n
	return nil
}

func (c *Correlation) compile() error {
	switch c.Type {
	case "event_count", "value_count", "temporal":
	default:
		return fmt.Errorf("%w: correlation type %q", ErrUnsupported, c.Type)
	}
	if len(c.Rules) == 0 {
		return errors.New("correlation.rules is required")
	}
	d, err := parseTimespan(c.Timespan)
	if err != nil {
		return err
	}
	c.Window = d
	if c.Type == "temporal" {
		c.Op, c.Threshold = "gte", len(c.Rules)
		return nil
	}
	for k, v := range c.Cond {
		switch k {
		case "field":
			c.Field = fmt.Sprint(v)
		case "gt", "gte", "lt", "lte", "eq":
			n, ok := v.(int)
			if !ok {
				return fmt.Errorf("correlation threshold %v is not an integer", v)
			}
			c.Op, c.Threshold = k, n
		default:
			return fmt.Errorf("%w: correlation condition key %q", ErrUnsupported, k)
		}
	}
	if c.Op == "" {
		return errors.New("correlation condition needs gt/gte/lt/lte/eq")
	}
	if c.Type == "value_count" && c.Field == "" {
		return errors.New("value_count needs condition.field")
	}
	return nil
}

// Compare applies the correlation operator.
func (c *Correlation) Compare(n int) bool {
	switch c.Op {
	case "gt":
		return n > c.Threshold
	case "gte":
		return n >= c.Threshold
	case "lt":
		return n < c.Threshold
	case "lte":
		return n <= c.Threshold
	case "eq":
		return n == c.Threshold
	}
	return false
}

func parseTimespan(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("correlation.timespan is required")
	}
	unit := s[len(s)-1]
	var n int
	if _, err := fmt.Sscanf(s[:len(s)-1], "%d", &n); err != nil || n <= 0 {
		return 0, fmt.Errorf("bad timespan %q", s)
	}
	switch unit {
	case 's':
		return time.Duration(n) * time.Second, nil
	case 'm':
		return time.Duration(n) * time.Minute, nil
	case 'h':
		return time.Duration(n) * time.Hour, nil
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("bad timespan unit in %q", s)
}
