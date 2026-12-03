//go:build linux

package hostruntime

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	tailOwner   = "0123456789abcdef0123456789abcdef"
	tailRuntime = "fedcba9876543210fedcba9876543210"
)

func consoleTailRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "diag", "console")
	old := consoleDiagnosticsRoot
	consoleDiagnosticsRoot = root
	t.Cleanup(func() { consoleDiagnosticsRoot = old })
	return root
}

func fleetWorkspace(owner string) string { return filepath.Join("/srv/ws", "fleet", owner) }

func readTail(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The helper child runs a real "guest" process whose stdout/stderr go through
// serialBound, exactly like the jailer, then blocks until it is killed.
func TestConsoleTailHelperChild(t *testing.T) {
	root := os.Getenv("CKP12_CONSOLE_CHILD_ROOT")
	if root == "" {
		t.Skip("helper child only")
	}
	consoleDiagnosticsRoot = root
	serial := &serialBound{tail: openConsoleTail(fleetWorkspace(tailOwner), tailRuntime)}
	if serial.tail == nil {
		fmt.Println("NO-TAIL")
		os.Exit(2)
	}
	guest := exec.Command("/bin/sh", "-c", `printf 'boot ok\n'; printf '\033[2Jclear\001\\\n' >&2; printf 'kernel panic marker-CKP12\n'`)
	guest.Stdout, guest.Stderr = serial, serial
	if err := guest.Run(); err != nil {
		fmt.Println("GUEST-FAILED")
		os.Exit(2)
	}
	fmt.Println("READY")
	time.Sleep(time.Minute) // killed by the parent; no cleanup ever runs
	os.Exit(3)
}

// A helper SIGKILLed after the guest wrote its console keeps the escaped tail
// on disk: nothing is buffered in the dead process.
func TestConsoleTailSurvivesHelperDeath(t *testing.T) {
	root := consoleTailRoot(t)
	child := exec.Command(os.Args[0], "-test.run", "^TestConsoleTailHelperChild$", "-test.count=1")
	child.Env = append(os.Environ(), "CKP12_CONSOLE_CHILD_ROOT="+root)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	if strings.TrimSpace(line) != "READY" {
		child.Process.Kill()
		child.Wait()
		t.Fatalf("child not ready: %q", line)
	}
	if err = child.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err == nil {
		t.Fatal("child was not killed")
	}
	path := filepath.Join(root, tailOwner, tailRuntime+".log")
	got := readTail(t, path)
	for _, want := range []string{"boot ok\n", `\x1b[2Jclear\x01\x5c` + "\n", "kernel panic marker-CKP12\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("tail lost %q after helper death: %q", want, got)
		}
	}
	if strings.ContainsAny(got, "\x1b\x01") || strings.Count(got, "\\") != 3 {
		t.Fatal("raw control bytes persisted")
	}
	for _, p := range []string{root, filepath.Join(root, tailOwner)} {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			t.Fatal("diagnostics directory mode", p, err)
		}
	}
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatal("tail file mode", err)
	}
}

func TestConsoleTailRotationCapsAndEscaping(t *testing.T) {
	root := consoleTailRoot(t)
	tail := openConsoleTail(fleetWorkspace(tailOwner), tailRuntime)
	if tail == nil {
		t.Fatal("tail unavailable")
	}
	serial := &serialBound{tail: tail}
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 64) // 1 KiB
	for i := 0; i < 200; i++ {
		if _, err := serial.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := serial.Write([]byte("LAST\x00\xff\n")); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(root, tailOwner, tailRuntime+".log")
	rotated := current + ".1"
	check := func(newest string) {
		t.Helper()
		a, b := readTail(t, current), readTail(t, rotated)
		if len(a) > consoleTailFileBytes || len(b) > consoleTailFileBytes || len(a)+len(b) > 2*consoleTailFileBytes {
			t.Fatalf("tail over its bound: %d + %d", len(a), len(b))
		}
		if !strings.HasSuffix(a, newest) {
			t.Fatalf("tail lost its newest bytes %q", newest)
		}
	}
	check(`LAST\x00\xff` + "\n")
	// One write larger than a file keeps only its tail, on an escape boundary.
	// The cut lands 2 bytes into an escape and moves to the next one.
	tail.write(append(bytes.Repeat([]byte{0x1b}, consoleTailFileBytes), 'z', 'z'))
	a := readTail(t, current)
	if len(a) != consoleTailFileBytes-2 || !strings.HasPrefix(a, `\x1b`) || !strings.HasSuffix(a, `\x1bzz`) {
		t.Fatalf("oversized write not cut on an escape boundary: %d %q", len(a), a[:8])
	}
	tail.write([]byte("FINAL\n"))
	check("FINAL\n")
	entries, _ := os.ReadDir(filepath.Join(root, tailOwner))
	if len(entries) != 2 {
		t.Fatal("rotation left extra files", len(entries))
	}
	// The serial bound and its error are unchanged by the tail.
	big := &serialBound{tail: tail}
	if _, err := big.Write(make([]byte, 2<<20+1)); err == nil || !big.over() {
		t.Fatal("serial bound changed")
	}
}

func TestConsoleTailPrunesRuntimesAndOwners(t *testing.T) {
	root := consoleTailRoot(t)
	ids := func(prefix string, n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s%024x", prefix, i))
		}
		return out
	}
	runtimes := ids("aaaaaaaa", 7)
	for i, id := range runtimes {
		tail := openConsoleTail(fleetWorkspace(tailOwner), id)
		if tail == nil {
			t.Fatal("tail unavailable", i)
		}
		tail.write([]byte("x\n"))
		when := time.Now().Add(time.Duration(i-10) * time.Minute)
		os.Chtimes(filepath.Join(root, tailOwner, id+".log"), when, when)
	}
	foreign := filepath.Join(root, tailOwner, "operator-note.txt")
	if err := os.WriteFile(foreign, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(root, tailOwner))
	kept := map[string]bool{}
	for _, e := range entries {
		kept[e.Name()] = true
	}
	if len(kept) != consoleTailRuntimesPerOwner+1 || !kept["operator-note.txt"] {
		t.Fatal("runtime bound", kept)
	}
	for _, id := range runtimes[len(runtimes)-consoleTailRuntimesPerOwner:] {
		if !kept[id+".log"] {
			t.Fatal("pruned a newer runtime", id, kept)
		}
	}
	owners := ids("bbbbbbbb", consoleTailOwners+5)
	for i, owner := range owners {
		if openConsoleTail(fleetWorkspace(owner), tailRuntime) == nil {
			t.Fatal("owner tail unavailable", i)
		}
		when := time.Now().Add(time.Duration(i) * time.Second)
		os.Chtimes(filepath.Join(root, owner, tailRuntime+".log"), when, when)
	}
	// The first owner keeps a foreign file and cannot be removed; it never
	// lets the bound grow, newer owners are pruned instead.
	dirs, _ := os.ReadDir(root)
	if len(dirs) != consoleTailOwners {
		t.Fatal("owner bound", len(dirs))
	}
	if got, err := os.ReadFile(foreign); err != nil || string(got) != "keep" {
		t.Fatal("foreign file removed", err)
	}
	if _, err := os.Lstat(filepath.Join(root, owners[len(owners)-1])); err != nil {
		t.Fatal("newest owner pruned")
	}
}

func TestConsoleTailRefusesUnsafeLocations(t *testing.T) {
	root := consoleTailRoot(t)
	for _, c := range []struct{ workspace, runtime string }{
		{fleetWorkspace(tailOwner), "../escape"},
		{fleetWorkspace("not-an-owner"), tailRuntime},
		{fleetWorkspace(tailOwner), strings.ToUpper(tailRuntime)},
	} {
		if openConsoleTail(c.workspace, c.runtime) != nil {
			t.Fatal("unsafe identifiers accepted", c)
		}
	}
	if tail := openConsoleTail("/srv/single-profile", tailRuntime); tail == nil || filepath.Dir(tail.path) != filepath.Join(root, "base") {
		t.Fatal("non-fleet workspace not kept under base")
	}
	// A symlinked owner directory is refused, not followed.
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(root, tailOwner)); err != nil {
		t.Fatal(err)
	}
	if openConsoleTail(fleetWorkspace(tailOwner), tailRuntime) != nil {
		t.Fatal("symlinked owner directory accepted")
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatal("wrote through a symlink")
	}
	// A group/world accessible owner directory is refused.
	open := "1111111111111111111111111111111a"
	if err := os.Mkdir(filepath.Join(root, open), 0755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(root, open), 0755)
	if openConsoleTail(fleetWorkspace(open), tailRuntime) != nil {
		t.Fatal("non-private owner directory accepted")
	}
	// A symlink planted at the tail file name is never followed.
	owner := "2222222222222222222222222222222b"
	tail := openConsoleTail(fleetWorkspace(owner), tailRuntime)
	if tail == nil {
		t.Fatal("tail unavailable")
	}
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("v"), 0600)
	os.Remove(tail.path)
	if err := os.Symlink(victim, tail.path); err != nil {
		t.Fatal(err)
	}
	tail.write([]byte("guest bytes\n"))
	if got, _ := os.ReadFile(victim); string(got) != "v" || !tail.disabled {
		t.Fatal("followed a planted symlink", string(got), tail.disabled)
	}
}

// #663 review: (re)creating a tail file never follows a symlink planted at its
// name, so the O_TRUNC of a rotation can never truncate another file.
func TestConsoleTailCreateRefusesPlantedSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, tailRuntime+".log")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if (&consoleTail{path: link}).create() == nil {
		t.Fatal("created a tail through a symlink")
	}
	if got, _ := os.ReadFile(victim); string(got) != "keep" {
		t.Fatalf("symlink target changed: %q", got)
	}
}

// #663 review: every byte outside printable ASCII, newline and tab (and the
// backslash itself) is written as \xNN, including DEL (0x7f).
func TestConsoleEscapeEveryByte(t *testing.T) {
	for b := 0; b < 256; b++ {
		got := string(escapeConsole([]byte{byte(b)}))
		want := fmt.Sprintf(`\x%02x`, b)
		if b == '\n' || b == '\t' || (b >= 0x20 && b < 0x7f && b != '\\') {
			want = string(rune(b))
		}
		if got != want {
			t.Fatalf("byte %#02x escaped as %q, want %q", b, got, want)
		}
	}
}
