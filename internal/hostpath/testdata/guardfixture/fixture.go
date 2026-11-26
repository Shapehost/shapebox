// Package fixture is input for TestHostPathGuardFlagsFixture: every function
// named Bad* (or bad*) must be flagged by the SEC-16 guard, every Good* must
// not. The cases after ThroughGoodReassigned are the #655 review's soundness
// probes: each Bad* one was classified (a) or validated before the fix.
package fixture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var id = regexp.MustCompile(`^[0-9a-f]{32}$`)

// loose is anchored but admits '/' and "..": not an accepted validator.
var loose = regexp.MustCompile(`^[a-z./]{1,64}$`)

// Config is listed as configuration in the fixture tables.
type Config struct {
	Root string `json:"root"`
}

// Command is a record decoded from the wire.
type Command struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Loose string `json:"loose"`
	Other string `json:"other"`
}

func (c Command) Valid() bool {
	return id.MatchString(c.ID) && loose.MatchString(c.Loose) && c.Other == c.ID
}

func GoodValidatedField(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.ID) }

func GoodEqualToValidated(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.Other) }

func BadUnvalidatedField(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.Name) }

func BadLooseRegexp(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.Loose) }

func BadEntryParameter(cfg Config, name string) string { return filepath.Join(cfg.Root, name) }

func GoodEntryParameter(cfg Config, name string) (string, error) {
	if !id.MatchString(name) {
		return "", os.ErrInvalid
	}
	return filepath.Join(cfg.Root, name), nil
}

func GoodListing(cfg Config) []string {
	entries, _ := os.ReadDir(cfg.Root)
	var out []string
	for _, e := range entries {
		out = append(out, filepath.Join(cfg.Root, e.Name()))
	}
	return out
}

func BadLinkTarget(cfg Config) string {
	target, _ := os.Readlink(filepath.Join(cfg.Root, "current"))
	return filepath.Join(cfg.Root, target)
}

func badHelper(dir, name string) string { return filepath.Join(dir, name) }

func ThroughHelper(cfg Config, c Command) string { return badHelper(cfg.Root, c.Name) }

func goodHelper(dir, name string) string { return filepath.Join(dir, name) }

func ThroughGoodHelper(cfg Config, c Command) string { return goodHelper(cfg.Root, c.ID) }

func GoodConstant(cfg Config) string { return filepath.Join(cfg.Root, "state", "journal.json") }

// A parameter reassigned inside the function keeps both origins: the call
// site's constant and the assigned field (#655 review).
func badReassigned(name string, c Command) string {
	name = c.Name
	return filepath.Join("/owned", name)
}

func ThroughBadReassigned(c Command) string { return badReassigned("safe", c) }

func goodReassigned(name string, c Command) string {
	name = c.ID
	return filepath.Join("/owned", name)
}

func ThroughGoodReassigned(c Command) string { return goodReassigned("safe", c) }

// --- #655 review probes --------------------------------------------------

// Wire is decoded from the wire; Inv, Disc and Peer are "checked" in ways
// that prove nothing.
type Wire struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Inv  string `json:"inv"`
	Disc string `json:"disc"`
	Peer string `json:"peer"`
}

// Weird returns true when Inv is NOT an id: an inverted verdict.
func (w Wire) Weird() bool { return !id.MatchString(w.Inv) }

// Log prints the verdict and ignores it.
func (w Wire) Log() { fmt.Println(id.MatchString(w.Disc)) }

func BadInvertedVerdict(w Wire) string { return filepath.Join("/owned", w.Inv) }

func BadDiscardedVerdict(w Wire) string { return filepath.Join("/owned", w.Disc) }

func BadChannel(w Wire) string {
	ch := make(chan string, 1)
	ch <- w.Name
	n := <-ch
	return filepath.Join("/owned", n)
}

func BadCommaOkReceive(w Wire) string {
	ch := make(chan string, 1)
	ch <- w.Name
	n, _ := <-ch
	return filepath.Join("/owned", n)
}

func BadRangeChannel(w Wire) string {
	ch := make(chan string, 1)
	ch <- w.Name
	close(ch)
	out := ""
	for n := range ch {
		out = filepath.Join("/owned", n)
	}
	return out
}

func BadAddressDecoded(b []byte) string {
	var name string
	_ = json.Unmarshal(b, &name)
	return filepath.Join("/owned", name)
}

func GoodAddressDecodedValidated(b []byte) (string, error) {
	var name string
	if json.Unmarshal(b, &name) != nil || !id.MatchString(name) {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func BadPointerWrite(w Wire) string {
	p := new(string)
	*p = w.Name
	return filepath.Join("/owned", *p)
}

type holder struct{ name string }

func newHolder() *holder { return &holder{name: "const"} }

func BadFieldPointer(w Wire) string {
	h := newHolder()
	p := &h.name
	*p = w.Name
	return filepath.Join("/owned", h.name)
}

type hostCopy struct{ Name string }

func newHostCopy() hostCopy { return hostCopy{Name: "const"} }

type wireName struct {
	Name string `json:"name"`
}

func BadConversion(w wireName) string {
	h := hostCopy(w)
	return filepath.Join("/owned", h.Name)
}

type untagged struct{ Name string }

func newUntagged() untagged { return untagged{Name: "const"} }

func BadUntaggedDecoded(b []byte) string {
	var u untagged
	_ = json.Unmarshal(b, &u)
	return filepath.Join("/owned", u.Name)
}

type joiner struct{}

func (joiner) badMethodJoin(name string) string { return filepath.Join("/owned", name) }

func CallMethodConstant() string { return joiner{}.badMethodJoin("safe") }

func ThroughMethodValue(w Wire) string {
	f := joiner{}.badMethodJoin
	return f(w.Name)
}

func badCallbackJoin(name string) string { return filepath.Join("/owned", name) }

func CallCallbackConstant() string { return badCallbackJoin("safe") }

func apply(f func(string) string, s string) string { return f(s) }

func ThroughCallback(w Wire) string { return apply(badCallbackJoin, w.Name) }

func goodCallbackJoin(name string) string { return filepath.Join("/owned", name) }

func applyConstant(f func(string) string) string { return f("journal.json") }

func ThroughGoodCallback() string { return applyConstant(goodCallbackJoin) }

func badGenericJoin[T, U any](_ T, _ U, name string) string { return filepath.Join("/owned", name) }

func CallGenericConstant() string { return badGenericJoin[int, int](1, 2, "safe") }

func ThroughGeneric(w Wire) string { return badGenericJoin(1, 2, w.Name) }

func BadClosureCapture(w Wire) func() string {
	n := w.Name
	return func() string { return filepath.Join("/owned", n) }
}

var current = "/owned"

func SetCurrent(w Wire) { current = w.Name }

func BadPackageVariable() string { return filepath.Join(current, "x") }

func BadPrefixSlice(name string) (string, error) {
	if len(name) < 32 || !id.MatchString(name[:32]) {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func BadSplitFirst(name string) (string, error) {
	if !id.MatchString(strings.Split(name, "/")[0]) {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func BadWrongPolarity(name string) (string, error) {
	if id.MatchString(name) {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func BadConjunctionRefusal(name string, strict bool) (string, error) {
	if strict && !id.MatchString(name) {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

// A refusing == says nothing about the value that passes.
func BadEqualityWrongPolarity(w Wire, c Command) string {
	if w.Peer == c.ID {
		return ""
	}
	return filepath.Join("/owned", w.Peer)
}

func checkID(s string) error {
	if !id.MatchString(s) {
		return os.ErrInvalid
	}
	return nil
}

func GoodErrorVerdict(name string) (string, error) {
	if err := checkID(name); err != nil {
		return "", err
	}
	return filepath.Join("/owned", name), nil
}

func BadIgnoredErrorVerdict(name string) string {
	_ = checkID(name)
	return filepath.Join("/owned", name)
}

func GoodVerdictVariable(name string) (string, error) {
	ok := id.MatchString(name)
	if !ok {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func GoodSwitchVerdict(name string) (string, error) {
	switch {
	case !id.MatchString(name):
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func GoodSubmatchVerdict(name string) (string, error) {
	m := id.FindStringSubmatch(name)
	if len(m) != 1 {
		return "", os.ErrInvalid
	}
	return filepath.Join("/owned", name), nil
}

func BadConcatenatedPath(w Wire) error { return os.Remove("/owned" + "/" + w.Name) }

func BadSprintfPath(w Wire) error {
	return os.WriteFile(fmt.Sprintf("/owned/%s.json", w.Name), nil, 0o600)
}

func BadConcatenatedVariable(w Wire) error {
	p := "/owned/" + w.Name
	return os.Remove(p)
}

func GoodConcatenatedPath(cfg Config, c Command) error {
	return os.Remove(cfg.Root + "/" + c.ID)
}
