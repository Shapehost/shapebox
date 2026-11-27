package rulecheck

import (
	"fmt"
	"strings"
)

// Selector is one metric selector of a PromQL expression: the metric name,
// its label matchers (label → matched value or pattern) and each matcher's
// operator (=, !=, =~ or !~).
type Selector struct {
	Metric   string
	Matchers map[string]string
	Ops      map[string]string
}

// Expression is what Analyze extracts from a PromQL expression.
type Expression struct {
	Selectors []Selector
	// Grouping lists the label names of every by, without, on and ignoring
	// clause, and of group_left/group_right include lists.
	Grouping []string
}

// functions lists the PromQL functions and aggregation operators the rule
// files may call. Anything else followed by "(" is an error, so a typo in a
// function name is not read as a metric.
var functions = map[string]bool{
	"abs": true, "absent": true, "absent_over_time": true, "avg": true, "avg_over_time": true,
	"bottomk": true, "ceil": true, "changes": true, "clamp": true, "clamp_max": true, "clamp_min": true,
	"count": true, "count_over_time": true, "delta": true, "deriv": true, "floor": true, "group": true,
	"histogram_quantile": true, "increase": true, "irate": true, "last_over_time": true, "max": true,
	"max_over_time": true, "min": true, "min_over_time": true, "predict_linear": true,
	"present_over_time": true, "quantile": true, "quantile_over_time": true, "rate": true,
	"resets": true, "round": true, "scalar": true, "stddev": true, "sum": true, "sum_over_time": true,
	"time": true, "timestamp": true, "topk": true, "vector": true,
}

// grouping keywords take a parenthesized label list (group_left and
// group_right may also stand alone).
var grouping = map[string]bool{"by": true, "without": true, "on": true, "ignoring": true, "group_left": true, "group_right": true}

var keywords = map[string]bool{"and": true, "or": true, "unless": true, "bool": true, "offset": true, "atan2": true, "inf": true, "nan": true}

func identStart(c byte) bool {
	return c == '_' || c == ':' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func identPart(c byte) bool { return identStart(c) || (c >= '0' && c <= '9') }

// Selectors extracts every metric selector of expr. It refuses selectors
// without a metric name, unknown functions and unbalanced brackets.
func Selectors(expr string) ([]Selector, error) {
	e, err := Analyze(expr)
	return e.Selectors, err
}

// Analyze extracts the selectors and grouping labels of expr, with the
// refusals of Selectors.
func Analyze(expr string) (Expression, error) {
	var out []Selector
	var grouped []string
	s := expr
	i := 0
	skipSpace := func(j int) int {
		for j < len(s) && (s[j] == ' ' || s[j] == '\n' || s[j] == '\t' || s[j] == '\r') {
			j++
		}
		return j
	}
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\n' || c == '\t' || c == '\r':
			i++
		case c == '"' || c == '\'' || c == '`':
			end, err := skipString(s, i)
			if err != nil {
				return Expression{}, err
			}
			i = end
		case c == '#':
			return Expression{}, fmt.Errorf("comments are not allowed in expressions")
		case c == '[':
			end := strings.IndexByte(s[i:], ']')
			if end < 0 {
				return Expression{}, fmt.Errorf("unterminated range")
			}
			i += end + 1
		case c == '{':
			return Expression{}, fmt.Errorf("a selector must name its metric (no bare {…})")
		case c == ']' || c == '}':
			return Expression{}, fmt.Errorf("unbalanced %q", c)
		case (c >= '0' && c <= '9') || c == '.':
			for i < len(s) && (identPart(s[i]) || s[i] == '.') {
				i++
			}
		case identStart(c):
			j := i
			for j < len(s) && identPart(s[j]) {
				j++
			}
			word := s[i:j]
			next := skipSpace(j)
			lower := strings.ToLower(word)
			switch {
			case grouping[lower]:
				i = next
				if next < len(s) && s[next] == '(' {
					end := strings.IndexByte(s[next:], ')')
					if end < 0 {
						return Expression{}, fmt.Errorf("unterminated %s list", word)
					}
					for _, l := range strings.Split(s[next+1:next+end], ",") {
						if l = strings.TrimSpace(l); l != "" {
							grouped = append(grouped, l)
						}
					}
					i = next + end + 1
				}
				continue
			case keywords[lower]:
				i = j
				continue
			case next < len(s) && s[next] == '(':
				if !functions[word] {
					return Expression{}, fmt.Errorf("unknown function %s", word)
				}
				i = j
				continue
			case functions[word] && (strings.HasPrefix(s[next:], "by") || strings.HasPrefix(s[next:], "without")):
				// An aggregation with a leading modifier: sum by (l) (expr).
				k := next
				for k < len(s) && identPart(s[k]) {
					k++
				}
				if m := s[next:k]; m == "by" || m == "without" {
					i = j
					continue
				}
			}
			sel := Selector{Metric: word, Matchers: map[string]string{}, Ops: map[string]string{}}
			i = j
			if next < len(s) && s[next] == '{' {
				end, err := matchers(s, next, sel.Matchers, sel.Ops)
				if err != nil {
					return Expression{}, fmt.Errorf("%s: %v", word, err)
				}
				i = end
			}
			out = append(out, sel)
		default:
			i++
		}
	}
	return Expression{Selectors: out, Grouping: grouped}, nil
}

func skipString(s string, i int) (int, error) {
	q := s[i]
	for j := i + 1; j < len(s); j++ {
		if s[j] == '\\' && q != '`' {
			j++
			continue
		}
		if s[j] == q {
			return j + 1, nil
		}
	}
	return 0, fmt.Errorf("unterminated string")
}

// matchers parses `{label op "value", …}` starting at s[i] == '{' and
// returns the index after the closing brace.
func matchers(s string, i int, into, ops map[string]string) (int, error) {
	i++
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == ',' || s[i] == '\n') {
			i++
		}
		if i >= len(s) {
			return 0, fmt.Errorf("unterminated matchers")
		}
		if s[i] == '}' {
			return i + 1, nil
		}
		j := i
		for j < len(s) && identPart(s[j]) {
			j++
		}
		if j == i || !identStart(s[i]) {
			return 0, fmt.Errorf("expected a label name")
		}
		label := s[i:j]
		for j < len(s) && s[j] == ' ' {
			j++
		}
		op := ""
		for _, candidate := range []string{"=~", "!~", "!=", "="} {
			if strings.HasPrefix(s[j:], candidate) {
				op = candidate
				break
			}
		}
		if op == "" {
			return 0, fmt.Errorf("expected a matcher operator after %s", label)
		}
		j += len(op)
		for j < len(s) && s[j] == ' ' {
			j++
		}
		if j >= len(s) || (s[j] != '"' && s[j] != '\'') {
			return 0, fmt.Errorf("expected a quoted value for %s", label)
		}
		end, err := skipString(s, j)
		if err != nil {
			return 0, err
		}
		if _, dup := into[label]; dup {
			return 0, fmt.Errorf("label %s matched twice", label)
		}
		into[label] = s[j+1 : end-1]
		ops[label] = op
		i = end
	}
}
