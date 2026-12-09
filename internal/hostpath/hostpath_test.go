package hostpath_test

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

func TestComponentRefusesHostileComponents(t *testing.T) {
	for _, c := range hostpathtest.Components() {
		err := hostpath.Component(c.Value)
		if !c.Lexical {
			if err != nil {
				t.Errorf("%s: Component(%q) = %v, want nil (a lexically single component)", c.Name, c.Value, err)
			}
			continue
		}
		var ce *hostpath.ComponentError
		if !errors.As(err, &ce) || !errors.Is(err, hostpath.ErrUnsafeComponent) {
			t.Errorf("%s: Component(%q) = %v, want a *ComponentError wrapping ErrUnsafeComponent", c.Name, c.Value, err)
			continue
		}
		if strings.Contains(err.Error(), c.Value) && c.Value != "" {
			t.Errorf("%s: refusal echoes the component: %q", c.Name, err)
		}
	}
	for _, ok := range []string{hostpathtest.ValidID, "a", "a..b", ".hidden", "name.json", strings.Repeat("a", hostpath.MaxComponentBytes)} {
		if err := hostpath.Component(ok); err != nil {
			t.Errorf("Component(%q) = %v", ok, err)
		}
	}
}

func TestComponentReasons(t *testing.T) {
	for in, want := range map[string]hostpath.Reason{
		"": hostpath.ReasonEmpty, ".": hostpath.ReasonDot, "..": hostpath.ReasonDot, "a/b": hostpath.ReasonSeparator,
		`a\b`: hostpath.ReasonSeparator, "a\x00": hostpath.ReasonNUL, "a\n": hostpath.ReasonControl, "a\x7f": hostpath.ReasonControl,
		"∕": hostpath.ReasonNonASCII, strings.Repeat("x", 256): hostpath.ReasonTooLong,
	} {
		var ce *hostpath.ComponentError
		if err := hostpath.Component(in); !errors.As(err, &ce) || ce.Reason != want {
			t.Errorf("Component(%q) = %v, want reason %s", in, err, want)
		}
	}
}

func TestIDRefusesEveryHostileComponent(t *testing.T) {
	for _, c := range hostpathtest.Components() {
		if err := hostpath.ID(c.Value); !errors.Is(err, hostpath.ErrUnsafeComponent) {
			t.Errorf("%s: ID(%q) = %v, want ErrUnsafeComponent", c.Name, c.Value, err)
		}
	}
	if err := hostpath.ID(hostpathtest.ValidID); err != nil {
		t.Fatal(err)
	}
}

func TestJoinStaysBelowRoot(t *testing.T) {
	root := t.TempDir()
	for _, c := range hostpathtest.Components() {
		for _, parts := range [][]string{{c.Value}, {"ok", c.Value}, {c.Value, "ok"}} {
			got, err := hostpath.Join(root, parts...)
			if c.Lexical {
				if !errors.Is(err, hostpath.ErrUnsafeComponent) || got != "" {
					t.Errorf("%s: Join(root, %q) = %q, %v, want refusal", c.Name, parts, got, err)
				}
				continue
			}
			if err != nil || got != filepath.Join(append([]string{root}, parts...)...) || !strings.HasPrefix(got, root+"/") {
				t.Errorf("%s: Join(root, %q) = %q, %v", c.Name, parts, got, err)
			}
		}
	}
	for _, bad := range []string{"", "relative", "/a/../b", "/a/", "/a\x00b"} {
		if _, err := hostpath.Join(bad, "x"); !errors.Is(err, hostpath.ErrUnsafeComponent) {
			t.Errorf("Join(%q, x) = %v, want root refusal", bad, err)
		}
	}
	if got, err := hostpath.Join(root); err != nil || got != root {
		t.Errorf("Join(root) = %q, %v", got, err)
	}
}

func TestSafePattern(t *testing.T) {
	for _, ok := range []string{`^[0-9a-f]{32}$`, `^[a-f0-9]{64}$`, `^([0-9a-f]{32})\.json$`, `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, `^(?:intent|result)-[0-9]{1,10}$`, `^(?i)[0-9a-f]{32}$`, `\A[0-9a-f]{32}\z`, `^(?i:[0-9a-f]){32}$`, `^[a-z]{1,8}\b[0-9]?$`} {
		if err := hostpath.SafePattern(regexp.MustCompile(ok)); err != nil {
			t.Errorf("SafePattern(%s) = %v", ok, err)
		}
	}
	for _, bad := range []string{
		`[0-9a-f]{32}`,           // unanchored
		`^[0-9a-f]{32}`,          // no end anchor
		`^[0-9a-f/]{32}$`,        // separator
		`^[0-9a-f]+$`,            // unbounded
		`^[a-z.]{1,8}$`,          // matches ".."
		`^[a-z]{0,8}$`,           // matches ""
		`^.{32}$`,                // any character
		`^[^/]{1,32}$`,           // NUL, backslash, non-ASCII
		`^[\x{2215}a-z]{1,8}$`,   // non-ASCII look-alike
		`^[a-z\\]{1,8}$`,         // backslash
		`^[a-z]{1,200}x{1,100}$`, // longer than NAME_MAX
		`^(?i)[a-z ]{1,8}$`,      // space
		`^(?i)k{1,100}$`,         // folds to the Kelvin sign U+212A (#655 review)
		`^(?i)xs{1,8}$`,          // folds to the long s U+017F
		`^(?i)[0-9]{1,8}k$`,      // a folded literal after a class
		// #655 review: adversarial forms.
		`^(?i)[k]{1,8}$`,                // a folded class (the parser adds U+212A)
		`^(?i:s)[0-9]{1,8}$`,            // a folded group
		`^\pL{1,8}$`,                    // a Unicode class
		`^[\p{Greek}a-z]{1,8}$`,         // a Unicode script in a class
		`^[[:print:]]{1,8}$`,            // space
		`^(?:a|/){1,8}$`,                // a separator in an alternation
		`^(?:a|\.){1,2}$`,               // matches ".." through an alternation
		`^(?:|[a-z]{1,8})$`,             // an empty alternative matches ""
		`^\x00?[a-z]{1,8}$`,             // NUL
		`^(?m)[a-z]{1,8}$`,              // line anchors: "a\n.." matches
		`^[a-z]{1,8}(?m:$)`,             // an end-of-line anchor
		`^[a-z]{1,8}$|^/$`,              // top-level alternation
		`^(?s:.){1,8}$`,                 // any character, newline included
		`^[a-z]{1,8}\b.?$`,              // any character after a boundary
		`^(?i)\x{01C5}$`,                // titlecase fold orbit (U+01C4..U+01C6)
		`^[a-z]{1,8}(?:\x{2024}){0,1}$`, // one-dot leader U+2024
	} {
		if err := hostpath.SafePattern(regexp.MustCompile(bad)); err == nil {
			t.Errorf("SafePattern(%s) = nil, want refusal", bad)
		}
	}
}

// FuzzSafePatternMatchesOnlyComponents checks the SafePattern proof against
// the regexp engine: whatever an accepted pattern matches is a safe
// Component (#655 review).
func FuzzSafePatternMatchesOnlyComponents(f *testing.F) {
	inputs := []string{"", ".", "..", "/", "\\", "\x00", "k", "K", "\u212a", "s", "\u017f", "a\n..", "..\n", "a b", "\u2215", "\u2024", "\u01c5", strings.Repeat("a", 256)}
	for _, p := range []string{`^[0-9a-f]{32}$`, `^(?i)k{1,100}$`, `^(?i)[a-z]{1,8}$`, `^(?:a|\.){1,2}$`, `^(?m)[a-z]{1,8}$`, `^\pL{1,8}$`, `^[^/]{1,8}$`, `^(?i)[0-9a-f]{32}$`, `^(?:intent|result)-[0-9]{1,10}$`, `\A[a-z.]{2,3}\z`} {
		for _, in := range inputs {
			f.Add(p, in)
		}
	}
	f.Fuzz(func(t *testing.T, pattern, input string) {
		re, err := regexp.Compile(pattern)
		if err != nil || hostpath.SafePattern(re) != nil || !re.MatchString(input) {
			return
		}
		if err := hostpath.Component(input); err != nil {
			t.Fatalf("SafePattern accepted %q, which matches %q: %v", pattern, input, err)
		}
	})
}

func FuzzJoinStaysBelowRoot(f *testing.F) {
	for _, c := range hostpathtest.Components() {
		f.Add(c.Value)
	}
	f.Fuzz(func(t *testing.T, component string) {
		root := "/srv/owned"
		got, err := hostpath.Join(root, component)
		if err != nil {
			if !errors.Is(err, hostpath.ErrUnsafeComponent) {
				t.Fatalf("untyped refusal %v", err)
			}
			return
		}
		if filepath.Dir(got) != root || filepath.Base(got) != component || hostpath.Component(component) != nil {
			t.Fatalf("Join(%q, %q) = %q", root, component, got)
		}
	})
}
