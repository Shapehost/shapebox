// Package hostpath is the central policy for host path components that come
// from the control plane, the node agent, a guest, a user or a file read from
// disk (SEC-16).
//
// A component is one name inside a directory the host owns. Component refuses
// every value that could leave that directory or name a different file than
// it appears to: the empty string, "." and "..", any separator ('/' or '\\'),
// NUL and other control bytes, any non-ASCII byte (so Unicode look-alikes of
// '/' or '.' such as U+2215, U+FF0F or U+2024 never reach a join) and names
// longer than NAME_MAX (255 bytes). Join applies Component to every
// component and checks that the result stays below its root.
//
// Most existing host code validates identifiers with package-local anchored
// regular expressions (for example `^[0-9a-f]{32}$`) in a command's Valid
// method. SafePattern is the policy those expressions must meet: the path
// inventory guard in this package's tests proves, for every expression it
// accepts as a validator, that SafePattern holds.
//
// Lexical validation does not stop a symlink swap. Code that opens a joined
// path must still open it without following links (O_NOFOLLOW on the leaf,
// descriptor-relative openat/openat2 with RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS
// below the root, or root-owned, non-writable ancestors).
package hostpath

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
)

// MaxComponentBytes is NAME_MAX on Linux.
const MaxComponentBytes = 255

// ErrUnsafeComponent is wrapped by every refusal of this package.
var ErrUnsafeComponent = errors.New("unsafe host path component")

// Reason names why a component was refused.
type Reason string

const (
	ReasonEmpty     Reason = "empty"
	ReasonDot       Reason = "dot"
	ReasonSeparator Reason = "separator"
	ReasonNUL       Reason = "nul"
	ReasonControl   Reason = "control"
	ReasonNonASCII  Reason = "non_ascii"
	ReasonTooLong   Reason = "too_long"
	ReasonPattern   Reason = "pattern"
	ReasonRoot      Reason = "root"
	ReasonEscape    Reason = "escape"
)

// ComponentError is the typed refusal of Component, ID and Join.
type ComponentError struct {
	Reason Reason
	// Length is the refused value's length; the value itself is not kept so
	// that a refusal never echoes attacker bytes into logs.
	Length int
}

func (e *ComponentError) Error() string {
	return fmt.Sprintf("%s: %s (%d bytes)", ErrUnsafeComponent, e.Reason, e.Length)
}

func (e *ComponentError) Unwrap() error { return ErrUnsafeComponent }

func refuse(r Reason, s string) error { return &ComponentError{Reason: r, Length: len(s)} }

// Component returns nil when s is one safe path component.
func Component(s string) error {
	switch {
	case s == "":
		return refuse(ReasonEmpty, s)
	case s == "." || s == "..":
		return refuse(ReasonDot, s)
	case len(s) > MaxComponentBytes:
		return refuse(ReasonTooLong, s)
	}
	for i := 0; i < len(s); i++ {
		switch b := s[i]; {
		case b == '/' || b == '\\':
			return refuse(ReasonSeparator, s)
		case b == 0:
			return refuse(ReasonNUL, s)
		case b < 0x20 || b == 0x7f:
			return refuse(ReasonControl, s)
		case b > 0x7f:
			return refuse(ReasonNonASCII, s)
		}
	}
	return nil
}

var id = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ID returns nil when s is a 32-character lowercase hexadecimal identifier,
// the form of every host-side operation, owner, checkpoint and snapshot id.
func ID(s string) error {
	if !id.MatchString(s) {
		if e := Component(s); e != nil {
			return e
		}
		return refuse(ReasonPattern, s)
	}
	return nil
}

// Join validates every component and joins them below root. root must be an
// absolute, clean path. The result is lexically below root.
func Join(root string, components ...string) (string, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.IndexByte(root, 0) >= 0 {
		return "", refuse(ReasonRoot, root)
	}
	for _, c := range components {
		if e := Component(c); e != nil {
			return "", e
		}
	}
	joined := filepath.Join(append([]string{root}, components...)...)
	if len(components) > 0 {
		if rel, e := filepath.Rel(root, joined); e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
			return "", refuse(ReasonEscape, joined)
		}
	}
	return joined, nil
}

// SafePattern returns nil when every string re matches is a safe Component:
// re is anchored at both ends, matches only printable ASCII other than '/'
// and '\\', has a bounded maximum length of at most MaxComponentBytes, does
// not match the empty string, and matches neither "." nor "..".
func SafePattern(re *regexp.Regexp) error {
	tree, e := syntax.Parse(re.String(), syntax.Perl)
	if e != nil {
		return e
	}
	tree = tree.Simplify()
	if tree.Op != syntax.OpConcat || len(tree.Sub) < 2 || tree.Sub[0].Op != syntax.OpBeginText || tree.Sub[len(tree.Sub)-1].Op != syntax.OpEndText {
		return errors.New("pattern is not anchored with ^ and $")
	}
	max, e := maxLength(tree)
	if e != nil {
		return e
	}
	if max > MaxComponentBytes {
		return fmt.Errorf("pattern matches up to %d bytes", max)
	}
	for _, s := range []string{"", ".", ".."} {
		if re.MatchString(s) {
			return fmt.Errorf("pattern matches %q", s)
		}
	}
	return safeRunes(tree)
}

func maxLength(r *syntax.Regexp) (int, error) {
	switch r.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginText, syntax.OpEndText, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0, nil
	case syntax.OpLiteral:
		n := 0
		for _, c := range r.Rune {
			w := 0
			for _, f := range literalRunes(c, r.Flags) {
				if l := len(string(f)); l > w {
					w = l
				}
			}
			n += w
		}
		return n, nil
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1, nil
	case syntax.OpCapture:
		return maxLength(r.Sub[0])
	case syntax.OpQuest:
		return maxLength(r.Sub[0])
	case syntax.OpRepeat:
		if r.Max < 0 {
			return 0, errors.New("pattern has an unbounded repeat")
		}
		n, e := maxLength(r.Sub[0])
		return n * r.Max, e
	case syntax.OpConcat:
		t := 0
		for _, s := range r.Sub {
			n, e := maxLength(s)
			if e != nil {
				return 0, e
			}
			t += n
		}
		return t, nil
	case syntax.OpAlternate:
		m := 0
		for _, s := range r.Sub {
			n, e := maxLength(s)
			if e != nil {
				return 0, e
			}
			if n > m {
				m = n
			}
		}
		return m, nil
	}
	return 0, fmt.Errorf("pattern has an unbounded or unsupported operator %v", r.Op)
}

// literalRunes is every rune a literal rune c matches: c itself and, for a
// case-insensitive literal, its whole Unicode simple case-folding orbit
// (regexp folds "k" to the Kelvin sign U+212A, not only to "K").
func literalRunes(c rune, flags syntax.Flags) []rune {
	out := []rune{c}
	if flags&syntax.FoldCase != 0 {
		for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
			out = append(out, f)
		}
	}
	return out
}

func safeRunes(r *syntax.Regexp) error {
	bad := func(c rune) bool { return c < 0x21 || c > 0x7e || c == '/' || c == '\\' }
	switch r.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return errors.New("pattern matches any character")
	case syntax.OpLiteral:
		for _, c := range r.Rune {
			for _, f := range literalRunes(c, r.Flags) {
				if bad(f) {
					return fmt.Errorf("pattern can match %q", f)
				}
			}
		}
	case syntax.OpCharClass:
		for i := 0; i+1 < len(r.Rune); i += 2 {
			for c := r.Rune[i]; c <= r.Rune[i+1]; c++ {
				if bad(c) {
					return fmt.Errorf("pattern can match %q", c)
				}
			}
		}
	}
	for _, s := range r.Sub {
		if e := safeRunes(s); e != nil {
			return e
		}
	}
	return nil
}
