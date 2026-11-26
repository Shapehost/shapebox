// Package rulecheck loads the checked-in Prometheus alert rule files and
// checks them against the metric families a component actually registers,
// so a renamed metric or label fails a test instead of silencing an alert.
//
// It reads a strict subset of YAML (block mappings and sequences, plain,
// double-quoted and single-quoted scalars, and |, |-, > and >- block scalars;
// full-line comments only) and refuses anything else. promtool remains the
// authority on Prometheus semantics; this package exists so the drift check
// needs no third-party dependency.
package rulecheck

import (
	"fmt"
	"strings"
)

// node is a parsed YAML value: exactly one of scalar, mapping or sequence.
type node struct {
	line    int
	scalar  *string
	keys    []string
	mapping map[string]*node
	seq     []*node
}

type yamlLine struct {
	no     int
	indent int
	text   string
}

func splitLines(data []byte) ([]yamlLine, error) {
	var out []yamlLine
	for i, raw := range strings.Split(string(data), "\n") {
		raw = strings.TrimRight(raw, "\r")
		if strings.ContainsRune(raw, '\t') {
			return nil, fmt.Errorf("line %d: tab characters are not supported", i+1)
		}
		trimmed := strings.TrimLeft(raw, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			// Blank and comment lines are kept only inside block scalars,
			// which re-read the raw text below.
			out = append(out, yamlLine{no: i + 1, indent: -1, text: raw})
			continue
		}
		if strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "...") {
			return nil, fmt.Errorf("line %d: document markers are not supported", i+1)
		}
		out = append(out, yamlLine{no: i + 1, indent: len(raw) - len(trimmed), text: strings.TrimRight(trimmed, " ")})
	}
	return out, nil
}

type parser struct {
	lines []yamlLine
	pos   int
}

func (p *parser) skipBlank() {
	for p.pos < len(p.lines) && p.lines[p.pos].indent < 0 {
		p.pos++
	}
}

func (p *parser) peek() (yamlLine, bool) {
	p.skipBlank()
	if p.pos >= len(p.lines) {
		return yamlLine{}, false
	}
	return p.lines[p.pos], true
}

func parseYAML(data []byte) (*node, error) {
	lines, err := splitLines(data)
	if err != nil {
		return nil, err
	}
	p := &parser{lines: lines}
	first, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("empty document")
	}
	if first.indent != 0 {
		return nil, fmt.Errorf("line %d: document must start at column 0", first.no)
	}
	n, err := p.block(0, "")
	if err != nil {
		return nil, err
	}
	if l, ok := p.peek(); ok {
		return nil, fmt.Errorf("line %d: unexpected content", l.no)
	}
	return n, nil
}

// block parses the mapping or sequence whose entries sit at exactly indent.
// first, when non-empty, is the remainder of a "- " line that opens the
// first mapping entry of a sequence item.
func (p *parser) block(indent int, first string) (*node, error) {
	l, ok := p.peek()
	if first == "" && (!ok || l.indent != indent) {
		return nil, fmt.Errorf("line %d: expected a block at column %d", l.no, indent)
	}
	if first == "" && (l.text == "-" || strings.HasPrefix(l.text, "- ")) {
		return p.sequence(indent)
	}
	return p.mapping(indent, first)
}

func (p *parser) sequence(indent int) (*node, error) {
	out := &node{line: p.lines[p.pos].no}
	for {
		l, ok := p.peek()
		if !ok || l.indent < indent {
			return out, nil
		}
		if l.indent > indent || !strings.HasPrefix(l.text, "- ") {
			return nil, fmt.Errorf("line %d: expected a sequence item at column %d", l.no, indent)
		}
		rest := strings.TrimLeft(l.text[2:], " ")
		if rest == "" || !strings.Contains(rest, ":") {
			return nil, fmt.Errorf("line %d: sequence items must be mappings", l.no)
		}
		itemIndent := indent + (len(l.text) - len(rest))
		p.pos++
		item, err := p.mapping(itemIndent, rest)
		if err != nil {
			return nil, err
		}
		item.line = l.no
		out.seq = append(out.seq, item)
	}
}

func (p *parser) mapping(indent int, first string) (*node, error) {
	out := &node{mapping: map[string]*node{}}
	pending := first
	pendingLine := 0
	if first != "" {
		pendingLine = p.lines[p.pos-1].no
	}
	for {
		var text string
		var no int
		if pending != "" {
			text, no, pending = pending, pendingLine, ""
		} else {
			l, ok := p.peek()
			if !ok || l.indent < indent {
				return out, nil
			}
			if l.indent > indent {
				return nil, fmt.Errorf("line %d: unexpected indentation", l.no)
			}
			if strings.HasPrefix(l.text, "- ") {
				return out, nil
			}
			text, no = l.text, l.no
			p.pos++
		}
		if out.line == 0 {
			out.line = no
		}
		key, value, ok := strings.Cut(text, ":")
		if !ok || key == "" || strings.ContainsAny(key, " \"'{}[],&*!|>%@`#") {
			return nil, fmt.Errorf("line %d: expected `key: value`", no)
		}
		if value != "" && value[0] != ' ' {
			return nil, fmt.Errorf("line %d: expected a space after %q", no, key+":")
		}
		if _, dup := out.mapping[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", no, key)
		}
		value = strings.TrimLeft(value, " ")
		var child *node
		var err error
		switch {
		case value == "":
			l, ok := p.peek()
			if !ok || l.indent <= indent {
				return nil, fmt.Errorf("line %d: %q has no value", no, key)
			}
			child, err = p.block(l.indent, "")
		case value == "|" || value == "|-" || value == ">" || value == ">-":
			child, err = p.blockScalar(indent, value, no)
		default:
			var s string
			s, err = parseScalar(value)
			if err != nil {
				err = fmt.Errorf("line %d: %v", no, err)
			}
			child = &node{line: no, scalar: &s}
		}
		if err != nil {
			return nil, err
		}
		out.keys = append(out.keys, key)
		out.mapping[key] = child
	}
}

// blockScalar reads the lines indented deeper than parent. Literal (|) keeps
// newlines and folded (>) joins lines with spaces; both strip the final
// newline because the -/clip difference does not matter for rule text.
func (p *parser) blockScalar(parent int, style string, no int) (*node, error) {
	var parts []string
	contentIndent := -1
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < 0 {
			// A "#" line indented under the key is block-scalar content in
			// YAML, not a comment; refuse it instead of dropping it.
			if strings.TrimSpace(l.text) != "" && len(l.text)-len(strings.TrimLeft(l.text, " ")) > parent {
				return nil, fmt.Errorf("line %d: comment lines inside block scalars are not supported", l.no)
			}
			if contentIndent >= 0 {
				parts = append(parts, "")
			}
			p.pos++
			continue
		}
		if l.indent <= parent {
			break
		}
		if contentIndent < 0 {
			contentIndent = l.indent
		}
		if l.indent < contentIndent {
			return nil, fmt.Errorf("line %d: block scalar indentation decreased", l.no)
		}
		parts = append(parts, strings.Repeat(" ", l.indent-contentIndent)+l.text)
		p.pos++
	}
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("line %d: empty block scalar", no)
	}
	sep := "\n"
	if strings.HasPrefix(style, ">") {
		sep = " "
	}
	s := strings.Join(parts, sep)
	return &node{line: no, scalar: &s}, nil
}

func parseScalar(v string) (string, error) {
	switch v[0] {
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			c := v[i]
			switch c {
			case '\\':
				if i+1 >= len(v) {
					return "", fmt.Errorf("unterminated escape")
				}
				i++
				switch v[i] {
				case '"', '\\', '/':
					b.WriteByte(v[i])
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					return "", fmt.Errorf("unsupported escape \\%c", v[i])
				}
			case '"':
				if i != len(v)-1 {
					return "", fmt.Errorf("content after closing quote")
				}
				return b.String(), nil
			default:
				b.WriteByte(c)
			}
		}
		return "", fmt.Errorf("unterminated double-quoted scalar")
	case '\'':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			if v[i] == '\'' {
				if i+1 < len(v) && v[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				if i != len(v)-1 {
					return "", fmt.Errorf("content after closing quote")
				}
				return b.String(), nil
			}
			b.WriteByte(v[i])
		}
		return "", fmt.Errorf("unterminated single-quoted scalar")
	case '&', '*', '!', '|', '>', '%', '@', '`', '{', '[', '#', ',', '?', '-':
		if v[0] == '-' && len(v) > 1 && v[1] != ' ' {
			break
		}
		return "", fmt.Errorf("unsupported plain scalar %q (quote it)", v)
	}
	if strings.Contains(v, ": ") || strings.Contains(v, " #") || strings.HasSuffix(v, ":") {
		return "", fmt.Errorf("plain scalar %q needs quoting", v)
	}
	return v, nil
}
