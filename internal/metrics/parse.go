package metrics

import (
	"bufio"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
)

// ParsedSample is one sample line of a text exposition.
type ParsedSample struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
}

// Key renders name{a="x",b="y"} with labels in sorted order; it is a stable
// identity for one series.
func (s ParsedSample) Key() string { return SeriesKey(s.Name, s.Labels) }

// SeriesKey renders a stable identity for name and labels.
func SeriesKey(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(labels[k]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// Exposition is a parsed text exposition.
type Exposition struct {
	Types   map[string]string
	Samples []ParsedSample
}

// MaxParseBytes bounds ParseText input.
const MaxParseBytes = 8 << 20

// ParseText parses the Prometheus text format 0.0.4 subset produced by this
// package (and by ordinary exporters): # TYPE lines, sample lines with
// optional labels and an optional timestamp. Input over MaxParseBytes, or any
// malformed sample line, is an error.
func ParseText(r io.Reader) (Exposition, error) {
	out := Exposition{Types: map[string]string{}}
	limited := &io.LimitedReader{R: r, N: MaxParseBytes + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			f := strings.Fields(line)
			if len(f) >= 4 && f[1] == "TYPE" {
				out.Types[f[2]] = f[3]
			}
			continue
		}
		s, err := parseSampleLine(line)
		if err != nil {
			return out, err
		}
		out.Samples = append(out.Samples, s)
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	if limited.N <= 0 {
		return out, errors.New("exposition exceeds parse bound")
	}
	return out, nil
}

func parseSampleLine(line string) (ParsedSample, error) {
	var s ParsedSample
	i := strings.IndexAny(line, "{ \t")
	if i <= 0 {
		return s, errors.New("malformed sample line")
	}
	s.Name = line[:i]
	if !metricName.MatchString(s.Name) {
		return s, errors.New("invalid sample name")
	}
	rest := line[i:]
	if rest[0] == '{' {
		labels, n, err := parseLabels(rest)
		if err != nil {
			return s, err
		}
		s.Labels = labels
		rest = rest[n:]
	}
	f := strings.Fields(rest)
	if len(f) < 1 || len(f) > 2 {
		return s, errors.New("malformed sample value")
	}
	v, err := parseValue(f[0])
	if err != nil {
		return s, err
	}
	s.Value = v
	return s, nil
}

func parseValue(v string) (float64, error) {
	switch v {
	case "+Inf", "Inf":
		return strconv.ParseFloat("+Inf", 64)
	case "-Inf":
		return strconv.ParseFloat("-Inf", 64)
	case "NaN":
		return strconv.ParseFloat("NaN", 64)
	}
	return strconv.ParseFloat(v, 64)
}

// parseLabels parses `{a="x",b="y"}` and returns the bytes consumed.
func parseLabels(s string) (map[string]string, int, error) {
	labels := map[string]string{}
	i := 1
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			return nil, 0, errors.New("unterminated labels")
		}
		if s[i] == '}' {
			return labels, i + 1, nil
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq <= 0 {
			return nil, 0, errors.New("malformed label")
		}
		name := strings.TrimSpace(s[i : i+eq])
		if !labelName.MatchString(name) {
			return nil, 0, errors.New("invalid label name")
		}
		i += eq + 1
		if i >= len(s) || s[i] != '"' {
			return nil, 0, errors.New("unquoted label value")
		}
		i++
		var b strings.Builder
		closed := false
		for i < len(s) {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				switch s[i+1] {
				case 'n':
					b.WriteByte('\n')
				case '\\':
					b.WriteByte('\\')
				case '"':
					b.WriteByte('"')
				default:
					b.WriteByte('\\')
					b.WriteByte(s[i+1])
				}
				i += 2
				continue
			}
			if c == '"' {
				closed = true
				i++
				break
			}
			b.WriteByte(c)
			i++
		}
		if !closed {
			return nil, 0, errors.New("unterminated label value")
		}
		if _, dup := labels[name]; dup {
			return nil, 0, errors.New("duplicate label")
		}
		labels[name] = b.String()
	}
}
