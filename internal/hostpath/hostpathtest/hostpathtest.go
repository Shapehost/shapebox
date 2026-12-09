// Package hostpathtest holds the SEC-16 hostile path component set and the
// fixtures the adversarial suites share: a temporary layout with sentinel
// files outside the owned root, a tree snapshot that detects anything created,
// changed or deleted, an inotify watch that detects reads of the sentinels
// (Linux), and a reflection helper that injects hostile values into the
// category (c) fields of a valid command.
package hostpathtest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Case is one hostile component. Lexical cases must be refused by
// hostpath.Component; the others are lexically single components that an
// identifier validator must still refuse (wrong alphabet, a planted symlink's
// name).
type Case struct {
	Name    string
	Value   string
	Lexical bool
}

// ValidID is a well-formed 32-hex identifier for building hostile variants.
const ValidID = "0123456789abcdef0123456789abcdef"

// Components returns the hostile component set.
func Components() []Case {
	return []Case{
		{"empty", "", true},
		{"dot", ".", true},
		{"dotdot", "..", true},
		{"parent", "../outside", true},
		{"parent-deep", "../../outside/secret", true},
		{"parent-id", "../" + ValidID, true},
		{"id-parent", ValidID + "/..", true},
		{"absolute", "/etc/passwd", true},
		{"absolute-id", "/" + ValidID, true},
		{"separator", ValidID[:16] + "/" + ValidID[16:], true},
		{"trailing-separator", ValidID + "/", true},
		{"dot-slash", "./" + ValidID, true},
		{"backslash", `..\outside`, true},
		{"nul", ValidID[:16] + "\x00" + ValidID[16:], true},
		{"nul-suffix", ValidID + "\x00", true},
		{"newline", ValidID + "\n", true},
		{"control", ValidID[:31] + "\x01", true},
		{"delete", ValidID[:31] + "\x7f", true},
		{"overlong", strings.Repeat("a", 256), true},
		{"overlong-hex", strings.Repeat("0", 4097), true},
		{"division-slash", "..∕outside", true},
		{"fullwidth-solidus", "..／outside", true},
		{"one-dot-leader", "․․", true},
		{"fullwidth-dots", "．．", true},
		{"cyrillic-a", ValidID[:31] + "а", true},
		{"combining-dot", ValidID[:31] + "ȧ", true},
		{"uppercase-id", strings.ToUpper(ValidID), false},
		{"short-id", ValidID[:31], false},
		{"long-id", ValidID + "0", false},
		{"symlink-name", "escape", false},
		{"percent-encoded", "%2e%2e%2foutside", false},
		{"space", " ", false},
		{"leading-dash", "-" + ValidID[1:], false},
	}
}

// Layout is a temporary tree: Base/outside holds sentinel files, Base/root is
// the owned root and Base/root/escape is a symlink to the sentinel directory.
type Layout struct {
	Base, Root, Outside string
	before              map[string]string
	watch               *watcher
}

// NewLayout creates the layout below t.TempDir().
func NewLayout(t testing.TB) *Layout {
	t.Helper()
	return NewLayoutAt(t, t.TempDir())
}

// NewLayoutAt creates the layout in base, an existing empty directory (for
// an entry point that requires its root below a protected namespace).
func NewLayoutAt(t testing.TB, base string) *Layout {
	t.Helper()
	l := &Layout{Base: base, Root: filepath.Join(base, "root"), Outside: filepath.Join(base, "outside")}
	for _, d := range []string{l.Root, l.Outside, filepath.Join(l.Outside, "dir"), filepath.Join(l.Outside, ValidID)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"secret", "passwd", filepath.Join("dir", "secret"), filepath.Join(ValidID, "secret"), ValidID + ".json"} {
		if err := os.WriteFile(filepath.Join(l.Outside, f), []byte("sentinel "+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../outside", filepath.Join(l.Root, "escape")); err != nil {
		t.Fatal(err)
	}
	return l
}

// Arm records the tree and starts watching the sentinel directories for any
// open, read, write, create, delete, rename or attribute change.
func (l *Layout) Arm(t testing.TB) {
	t.Helper()
	l.Close()
	l.before = Snapshot(t, l.Base)
	l.watch = newWatcher(t, l.Outside)
}

// Check fails the test if anything below Base changed or anything below
// Outside was touched since Arm, and re-arms.
func (l *Layout) Check(t testing.TB, label string) {
	t.Helper()
	if events := l.watch.drain(t); len(events) > 0 {
		t.Errorf("%s: sentinel directory touched: %s", label, strings.Join(events, ", "))
	}
	after := Snapshot(t, l.Base)
	if d := Diff(l.before, after); d != "" {
		t.Errorf("%s: tree changed: %s", label, d)
	}
	l.Arm(t)
}

// CheckOutside is Check for an entry point that legitimately creates files
// below Root: it fails the test only if the sentinel tree (Outside) changed
// or was touched since Arm, and re-arms.
func (l *Layout) CheckOutside(t testing.TB, label string) {
	t.Helper()
	if events := l.watch.drain(t); len(events) > 0 {
		t.Errorf("%s: sentinel directory touched: %s", label, strings.Join(events, ", "))
	}
	if d := Diff(outsideOnly(l.before), outsideOnly(Snapshot(t, l.Base))); d != "" {
		t.Errorf("%s: sentinel tree changed: %s", label, d)
	}
	l.Arm(t)
}

// outsideOnly keeps the sentinel tree's entries of a Snapshot of Base.
func outsideOnly(m map[string]string) map[string]string {
	out := map[string]string{}
	for p, v := range m {
		if p == "outside" || strings.HasPrefix(p, "outside"+string(filepath.Separator)) {
			out[p] = v
		}
	}
	return out
}

// Close stops the watch.
func (l *Layout) Close() {
	if l.watch != nil {
		l.watch.close()
		l.watch = nil
	}
}

// Snapshot maps every path below dir (relative, without following links) to
// its type, mode, size, link target or content digest.
func Snapshot(t testing.TB, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		desc := fmt.Sprintf("%v", info.Mode())
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			desc += " -> " + target
		case info.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			desc += fmt.Sprintf(" %d %s", len(b), hex.EncodeToString(h[:8]))
		}
		out[rel] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Diff describes the difference between two snapshots, or "".
func Diff(before, after map[string]string) string {
	var d []string
	for p, v := range after {
		if w, ok := before[p]; !ok {
			d = append(d, "created "+p)
		} else if w != v {
			d = append(d, "changed "+p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			d = append(d, "deleted "+p)
		}
	}
	sort.Strings(d)
	return strings.Join(d, ", ")
}

// Mutation is a copy of a value with one category (c) field set to a hostile
// component.
type Mutation struct {
	Field string // "pkg.Type.Field", as in the SEC-16 inventory
	Path  string // Go path inside the value, for messages
	Case  Case
	Value any
}

// Mutate returns, for every string field of v (recursively through structs,
// pointers, slices and arrays) whose inventory key is in fields, one deep
// copy per hostile component with only that field changed. It also returns
// the set of keys it found, so a suite can fail when a field it claims to
// cover is not present in its fixture.
func Mutate(v any, fields map[string]bool) ([]Mutation, map[string]bool) {
	var out []Mutation
	found := map[string]bool{}
	root := reflect.ValueOf(v)
	var paths [][]int
	var names []string
	var keys []string
	var walk func(x reflect.Value, idx []int, name string)
	walk = func(x reflect.Value, idx []int, name string) {
		switch x.Kind() {
		case reflect.Pointer:
			if !x.IsNil() {
				walk(x.Elem(), append(idx, -1), name)
			}
		case reflect.Struct:
			t := x.Type()
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if !f.IsExported() {
					continue
				}
				child := append(append([]int(nil), idx...), i)
				key := TypeKey(t) + "." + f.Name
				if f.Type.Kind() == reflect.String && fields[key] {
					found[key] = true
					paths = append(paths, child)
					names = append(names, name+"."+f.Name)
					keys = append(keys, key)
					continue
				}
				walk(x.Field(i), child, name+"."+f.Name)
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < x.Len(); i++ {
				walk(x.Index(i), append(append([]int(nil), idx...), -2-i), fmt.Sprintf("%s[%d]", name, i))
			}
		}
	}
	walk(root, nil, root.Type().String())
	for i, p := range paths {
		for _, c := range Components() {
			cp := DeepCopy(root)
			set(cp, p, c.Value)
			out = append(out, Mutation{Field: keys[i], Path: names[i], Case: c, Value: cp.Interface()})
		}
	}
	return out, found
}

func set(v reflect.Value, idx []int, s string) {
	if !v.CanSet() {
		n := reflect.New(v.Type()).Elem()
		n.Set(v)
		v = n
	}
	for _, i := range idx {
		switch {
		case i == -1:
			v = v.Elem()
		case i <= -2:
			v = v.Index(-2 - i)
		default:
			v = v.Field(i)
		}
	}
	v.SetString(s)
}

// DeepCopy copies v through pointers, slices, maps and exported struct
// fields.
func DeepCopy(v reflect.Value) reflect.Value {
	out := reflect.New(v.Type()).Elem()
	out.Set(deep(v))
	return out
}

func deep(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		n := reflect.New(v.Type().Elem())
		n.Elem().Set(deep(v.Elem()))
		return n
	case reflect.Struct:
		n := reflect.New(v.Type()).Elem()
		n.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if n.Field(i).CanSet() {
				n.Field(i).Set(deep(v.Field(i)))
			}
		}
		return n
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		n := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			n.Index(i).Set(deep(v.Index(i)))
		}
		return n
	case reflect.Array:
		n := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			n.Index(i).Set(deep(v.Index(i)))
		}
		return n
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		n := reflect.MakeMapWithSize(v.Type(), v.Len())
		it := v.MapRange()
		for it.Next() {
			n.SetMapIndex(it.Key(), deep(it.Value()))
		}
		return n
	}
	return v
}

// TypeKey is a named type's inventory key: its package path relative to the
// module (and to internal/) and its name, for example "checkpoint.Manifest".
func TypeKey(t reflect.Type) string {
	p := strings.TrimPrefix(t.PkgPath(), "github.com/shapehost/shapebox/")
	p = strings.TrimPrefix(p, "internal/")
	return p + "." + t.Name()
}
