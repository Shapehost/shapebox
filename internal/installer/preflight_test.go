package installer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOSAndMemoryParsing(t *testing.T) {
	id, version, err := parseOS([]byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"))
	if err != nil || id != "ubuntu" || version != "24.04" {
		t.Fatal(id, version, err)
	}
	if _, _, err = parseOS([]byte("ID=ubuntu\nID=other\nVERSION_ID=24.04")); err == nil {
		t.Fatal("duplicate OS accepted")
	}
	for _, input := range []string{"MemAvailable: 1 MB", "MemAvailable: 18446744073709551615 kB", "MemTotal: 5 kB", "MemAvailable: 2 kB\nMemAvailable: 3 kB"} {
		if _, err = parseMemory([]byte(input)); err == nil {
			t.Fatal("bad memory accepted", input)
		}
	}
	if got, err := parseMemory([]byte("MemTotal: 8 kB\nMemAvailable: 3 kB\n")); err != nil || got != 3072 {
		t.Fatal(got, err)
	}
}
func TestMountLongestBoundaryAndEscapes(t *testing.T) {
	data := []byte("1 0 8:1 / / rw - ext4 /dev/a rw\n2 1 8:2 / /data rw - xfs /dev/b rw\n3 1 8:3 / /data/nested rw - ext4 /dev/c rw\n4 1 8:4 / /space\\040dir rw - xfs /dev/d rw\n")
	for _, c := range []struct{ path, id, fs string }{{"/data/run", "2", "xfs"}, {"/database", "1", "ext4"}, {"/data/nested/run", "3", "ext4"}, {"/space dir/run", "4", "xfs"}} {
		id, fs, err := parseMount(data, c.path)
		if err != nil || id != c.id || fs != c.fs {
			t.Fatal(c, id, fs, err)
		}
	}
	if _, _, err := parseMount(append(data, []byte("5 1 8:5 / /data rw - xfs /dev/e rw\n")...), "/data/run"); err == nil {
		t.Fatal("stacked mount accepted")
	}
	if _, _, err := parseMount([]byte("malformed"), "/data"); err == nil {
		t.Fatal("malformed mountinfo accepted")
	}
}

func TestMountLiteralWhitespace(t *testing.T) {
	// Linux leaves Unicode whitespace literal, even in a bind mount root.
	data := []byte("1 0 8:1 / / rw - ext4 /dev/a rw\n" +
		"2 1 8:2 /source\u00a0/sub /data rw shared:3 - xfs /dev/b rw\n" +
		"3 2 8:3 / /data/name\u2003part rw - tmpfs none rw\n" +
		"4 2 8:4 / /data/name\u00a0part rw - xfs /dev/d\u00a0label rw\n")
	for _, tc := range []struct{ path, id, fs string }{
		{"/data/run", "2", "xfs"},
		{"/sub/run", "1", "ext4"},
		{"/data/name/run", "2", "xfs"},
		{"/data/name\u2003part/run", "3", "tmpfs"},
		{"/data/name\u00a0part/run", "4", "xfs"},
	} {
		if id, fs, err := parseMount(data, tc.path); err != nil || id != tc.id || fs != tc.fs {
			t.Errorf("%q: got %q %q, %v, want %q %q", tc.path, id, fs, err, tc.id, tc.fs)
		}
	}
}

func TestMountMalformedFields(t *testing.T) {
	const root = "1 0 8:1 / / rw - ext4 /dev/a rw\n"
	for _, row := range []string{
		"2 1 8:2  /sub /data rw - xfs /dev/b rw",
		"2 1 8:2 / /data  - xfs /dev/b rw",
		"2 1 8:2 / /data rw -  xfs /dev/b rw",
		"2 1 8:2 / /data rw - xfs /dev/b",
		"2 1 8:2 / /data rw - xfs /dev/b rw extra",
		"0 1 8:2 / /data rw - xfs /dev/b rw",
		"2\t1 8:2 / /data rw shared:3 - xfs /dev/b rw",
		"2\u00a01 1 8:2 / /data rw - xfs /dev/b rw",
		"2 1 8:2 / /data\\09 rw - xfs /dev/b rw",
	} {
		if id, fs, err := parseMount([]byte(root+row+"\n"), "/data/run"); err == nil || id != "" || fs != "" {
			t.Errorf("malformed mountinfo %q returned %q %q, %v", row, id, fs, err)
		}
	}
}

func TestStatusPriorityAndNoReadiness(t *testing.T) {
	s := Snapshot{Status: "PreflightPassed"}
	s.add("reboot", "NeedsReboot", "pending")
	if s.Status != "NeedsReboot" {
		t.Fatal(s.Status)
	}
	s.add("disk", "Blocked", "missing")
	s.add("note", "Observed", "note")
	if s.Status != "Blocked" {
		t.Fatal(s.Status)
	}
}
func TestSafePathRefusesSymlinksAndRoot(t *testing.T) {
	if _, err := safePath("/", true); err == nil {
		t.Fatal("root accepted")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "artifact")
	if err := os.WriteFile(target, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := safePath(link, false); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := safePath(filepath.Join(dir, "..", "artifact"), false); err == nil {
		t.Fatal("unclean path accepted")
	}
}
func TestHashCancellationAndBoundedRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bounded")
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 100)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := boundedRead(file, 20); err == nil {
		t.Fatal("read bound ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := hashArtifact(ctx, file); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled hash did not preserve context error", err)
	}
}

func TestWorkspaceMustBeStrictlyBelowQualifiedData(t *testing.T) {
	for _, workspace := range []string{"/var/lib/data", "/var/lib/data-other/runtime", "/var/lib/data/../other", "relative"} {
		if e := ValidateRuntimeWorkspace(Snapshot{DataDir: "/var/lib/data", Filesystem: "xfs", MountID: "1"}, workspace); e == nil {
			t.Fatal("unbound workspace accepted", workspace)
		}
	}
}
