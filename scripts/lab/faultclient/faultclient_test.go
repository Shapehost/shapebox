package faultclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	run  = "lw2-20261201-a1"
	boot = "d7a1d856-0f6c-4926-9782-064907e41b68"
	mach = "2222222222222222222222222222222a"
)

// Private makes a 0700 directory under the working directory: t.TempDir is
// under a world-writable /tmp, which Protected refuses by design.
func Private(t *testing.T) string {
	t.Helper()
	wd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	// A temporary macOS checkout can be reached through /var. Create
	// fixtures under the physical path so Protected sees no symlinks.
	wd, e = filepath.EvalSymlinks(wd)
	if e != nil {
		t.Fatal(e)
	}
	d, e := os.MkdirTemp(wd, ".fc-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestScopeIsExact(t *testing.T) {
	good := Scope{Case: "s1", Target: mach, Run: run, Boot: boot, Confirm: "s1:" + mach + ":" + run}
	if good.Check() != nil {
		t.Fatal("good scope refused")
	}
	for _, s := range []Scope{
		{Case: "s1", Target: mach, Run: run, Boot: boot, Confirm: "--lab-confirm=s1:" + mach + ":" + run},
		{Case: "s1", Target: mach, Run: run, Boot: boot, Confirm: "v1:" + mach + ":" + run},
		{Case: "s1", Target: mach, Run: run, Boot: boot, Confirm: "s1:" + mach + ":" + run + " "},
		{Case: "s1", Target: mach, Run: run, Boot: strings.ToUpper(boot), Confirm: good.Confirm},
		{Case: "s1", Target: mach, Run: "lw7-20261201-a1", Boot: boot, Confirm: "s1:" + mach + ":lw7-20261201-a1"},
		{Case: "s1", Target: strings.ToUpper(mach), Run: run, Boot: boot, Confirm: "s1:" + strings.ToUpper(mach) + ":" + run},
		{Case: "", Target: mach, Run: run, Boot: boot, Confirm: ":" + mach + ":" + run},
		{Case: "s1", Target: mach, Run: run + "-x", Boot: boot, Confirm: "s1:" + mach + ":" + run + "-x"},
	} {
		if s.Check() == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
}

func TestLoopbackOriginOnly(t *testing.T) {
	for _, o := range []string{"https://127.0.0.1:18443", "https://[::1]:18443"} {
		if _, e := LoopbackOrigin(o); e != nil {
			t.Fatal(o)
		}
	}
	for _, o := range []string{"http://127.0.0.1:18443", "https://127.0.0.1", "https://lab02.test:18443", "https://127.0.0.1:18443/",
		"https://u@127.0.0.1:18443", "https://127.0.0.1:18443?x", "https://192.0.2.1:18443"} {
		if _, e := LoopbackOrigin(o); e == nil {
			t.Fatal(o)
		}
	}
}

func TestProtectedFilesAndSessions(t *testing.T) {
	d := Private(t)
	os.Chmod(d, 0700)
	session := Session{Version: 1, Origin: "https://127.0.0.1:18443", UserID: strings.Repeat("1", 32), Cookie: "c", CSRF: "x", ExpiresAt: time.Now().Add(time.Hour)}
	put := func(v any, mode os.FileMode) {
		b, _ := json.Marshal(v)
		p := filepath.Join(d, "session.json")
		os.Remove(p)
		if e := os.WriteFile(p, b, mode); e != nil {
			t.Fatal(e)
		}
		os.Chmod(p, mode)
	}
	put(session, 0600)
	if s, e := LoadSession(d, session.Origin); e != nil || s.Cookie != "c" {
		t.Fatal("good session refused", e)
	}
	if _, e := LoadSession(d, "https://127.0.0.1:1"); e == nil {
		t.Fatal("other origin accepted")
	}
	put(session, 0644)
	if _, e := LoadSession(d, session.Origin); e == nil {
		t.Fatal("readable session accepted")
	}
	expired := session
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	put(expired, 0600)
	if _, e := LoadSession(d, session.Origin); e == nil {
		t.Fatal("expired session accepted")
	}
	put(map[string]any{"version": 1, "origin": session.Origin, "user_id": session.UserID, "cookie": "c", "csrf": "x", "expires_at": session.ExpiresAt, "extra": 1}, 0600)
	if _, e := LoadSession(d, session.Origin); e == nil {
		t.Fatal("unknown field accepted")
	}
	put(session, 0600)
	os.Chmod(d, 0755)
	if _, e := LoadSession(d, session.Origin); e == nil {
		t.Fatal("open state directory accepted")
	}
	os.Chmod(d, 0700)
	link := filepath.Join(d, "link.json")
	if e := os.Symlink(filepath.Join(d, "session.json"), link); e != nil {
		t.Fatal(e)
	}
	if _, e := Protected(link, 1<<10); e == nil {
		t.Fatal("symlink accepted")
	}
	if _, e := Protected(filepath.Join(d, "session.json"), 4); e == nil {
		t.Fatal("oversized file accepted")
	}
	if _, e := Protected("relative.json", 1<<10); e == nil {
		t.Fatal("relative path accepted")
	}
	if _, e := Roots(filepath.Join(d, "session.json")); e == nil {
		t.Fatal("a non-PEM CA accepted")
	}
}

func TestProtectedRefusesUnsafeAncestors(t *testing.T) {
	d := Private(t)
	parent := filepath.Join(d, "parent")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "input")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Protected(path, 64); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "alias")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Protected(filepath.Join(link, "input"), 64); err == nil {
		t.Fatal("symlinked parent accepted")
	}
	if err := os.Chmod(parent, 0720); err != nil {
		t.Fatal(err)
	}
	if _, err := Protected(path, 64); err == nil {
		t.Fatal("group-writable parent accepted")
	}
}

func TestReceiptIsWrittenOnce(t *testing.T) {
	d := Private(t)
	p := filepath.Join(d, "receipt.json")
	if e := WriteReceipt(p, map[string]int{"a": 1}); e != nil {
		t.Fatal(e)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0600 {
		t.Fatal("receipt mode", st.Mode())
	}
	if WriteReceipt(p, map[string]int{"a": 2}) == nil {
		t.Fatal("receipt overwritten")
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), `"a": 1`) {
		t.Fatal("receipt changed")
	}
	if WriteReceipt("receipt.json", 1) == nil {
		t.Fatal("relative receipt accepted")
	}
}

func TestClientCarriesTheSessionOnly(t *testing.T) {
	c := NewClient("https://127.0.0.1:18443", nil, Session{Cookie: "cookie-value", CSRF: "csrf-value"})
	h := c.Header()
	if h.Get("Origin") != c.Origin || h.Get("X-CSRF-Token") != "" || !strings.Contains(h.Get("Cookie"), CookieName+"=cookie-value") {
		t.Fatal(h)
	}
}
