package guestfile

import (
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// M7-03 path traversal: ValidName is the single name gate shared by the guest
// file contract, the file-stream contract, the browser/CLI client and the store.
// Every accepted name must be exactly one direct child of the workspace.
func TestValidNameRejectsTraversalAndAmbiguousNames(t *testing.T) {
	for _, name := range []string{
		"", ".", "..", "../x", "..\\x", "a/b", "/etc/passwd", "a/../b", "./a", "a/",
		"\\", "a\\b", "a\x00b", "a\nb", "a\rb", "a\tb", " a", "a ", "a b",
		".hidden", "-rf", "_x", "~root", "$HOME", "a:b", "a*b", "a?b", "a|b", "a;b",
		"‮a", "a​b", "é", "ａ", "a∕b", "a／b", "a%2fb", "%2e%2e",
		strings.Repeat("a", 129), strings.Repeat("a", 4096),
	} {
		if ValidName(name) {
			t.Errorf("unsafe name accepted: %q", name)
		}
	}
	for _, name := range []string{"a", "A", "0", "a..b", "a.b.c", "file.bin", "x-y_z", strings.Repeat("a", 128)} {
		if !ValidName(name) {
			t.Errorf("safe name refused: %q", name)
		}
	}
}

func FuzzValidNameIsOneDirectChild(f *testing.F) {
	for _, seed := range []string{"a", "..", "a/b", "a..b", "\x00", "é", strings.Repeat("a", 128)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if !ValidName(name) {
			return
		}
		const root = "/data/workspace"
		joined := filepath.Join(root, name)
		if filepath.Dir(joined) != root || filepath.Base(joined) != name || joined != root+"/"+name {
			t.Fatalf("accepted name %q escapes or aliases: %q", name, joined)
		}
		if !utf8.ValidString(name) || strings.ContainsAny(name, "/\\\x00") || name[0] == '.' || name[0] == '-' || len(name) > 128 {
			t.Fatalf("accepted name %q violates the documented alphabet", name)
		}
	})
}
