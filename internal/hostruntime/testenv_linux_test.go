//go:build linux

package hostruntime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// hostruntimeTestEnvironmentDoc explains every precondition checked here.
const hostruntimeTestEnvironmentDoc = "docs/testing/hostruntime-test-environment.md"

// TestMain refuses to run the package in an environment where whole families
// of fixtures would fail for reasons unrelated to the code under test. Without
// this check the symptoms are misleading: a group- or world-writable TMPDIR
// ancestor makes every checkpoint store fixture fail with
// checkpoint.ErrRecoveryRequired ("checkpoint store requires exact protected
// artifacts"), which reads like a product defect.
func TestMain(m *testing.M) {
	if problems := hostruntimeTestEnvironmentProblems(); len(problems) > 0 {
		fmt.Fprintf(os.Stderr, "hostruntime tests: the test environment does not meet %d precondition(s); see %s\n", len(problems), hostruntimeTestEnvironmentDoc)
		for _, p := range problems {
			fmt.Fprintf(os.Stderr, "  - %s\n", p)
		}
		os.Exit(2)
	}
	os.Exit(m.Run())
}

// hostruntimeTestEnvironmentProblems names every unmet precondition that
// affects fixtures regardless of the test user. Root-only fixtures check
// requireRoot themselves.
func hostruntimeTestEnvironmentProblems() []string {
	var problems []string
	if p := machineIDProblem("/etc/machine-id"); p != "" {
		problems = append(problems, p)
	}
	for _, d := range fixtureParents() {
		problems = append(problems, fixtureDirProblems(d.source, d.dir, os.Geteuid())...)
	}
	return problems
}

type fixtureParent struct{ source, dir string }

// fixtureParents lists, once each, the directories fixtures are created under:
//   - t.TempDir uses GOTMPDIR when it is set (testing's TempDir calls
//     os.MkdirTemp(os.Getenv("GOTMPDIR"), ...)) and os.TempDir (TMPDIR)
//     otherwise; some fixtures use os.TempDir directly;
//   - the checkpoint projection, backend, cleanup and disposal fixtures use
//     AGENTS_CHECKPOINT_TEST_PARENT, or the home directory when it is unset;
//   - the qualification provenance fixture always uses the home directory.
func fixtureParents() []fixtureParent {
	var out []fixtureParent
	seen := map[string]bool{}
	add := func(source, dir string) {
		if !seen[dir] {
			seen[dir] = true
			out = append(out, fixtureParent{source, dir})
		}
	}
	if v := os.Getenv("GOTMPDIR"); v != "" {
		add("GOTMPDIR", v)
	}
	add("TMPDIR", os.TempDir())
	if v := os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT"); v != "" {
		add("AGENTS_CHECKPOINT_TEST_PARENT", v)
	}
	if home, e := os.UserHomeDir(); e != nil {
		out = append(out, fixtureParent{"HOME", ""})
	} else {
		add("HOME", home)
	}
	return out
}

func machineIDProblem(path string) string {
	raw, e := os.ReadFile(path)
	if e != nil {
		return fmt.Sprintf("machine-id: %v. Host generation fixtures read it as ObserveHostGeneration does on a node; "+
			"in a container create one, for example: head -c16 /dev/urandom | od -An -tx1 | tr -d ' \\n' > %s", e, path)
	}
	if !operationPattern.MatchString(strings.TrimSpace(string(raw))) {
		return fmt.Sprintf("machine-id: %s is not 32 lowercase hex digits, so host generation observation refuses it as \"invalid machine identity\"", path)
	}
	return ""
}

// fixtureDirProblems checks a directory fixtures are created under; source
// names the variable that selected it.
func fixtureDirProblems(source, dir string, euid int) []string {
	where := fmt.Sprintf("%s=%s", source, dir)
	if dir == "" {
		return []string{source + " is not set; fixtures are created under it"}
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return []string{where + ": must be an absolute clean path"}
	}
	var st unix.Statfs_t
	if e := unix.Statfs(dir, &st); e != nil {
		return []string{fmt.Sprintf("%s: %v", where, e)}
	}
	fs := filesystemName(int64(st.Type))
	var problems []string
	// checkpoint.Open and the protected profile namespace (trusted) walk every
	// ancestor of a workspace and refuse a symlink, a foreign owner or a
	// group/other write bit. A refusal surfaces as ErrRecoveryRequired.
	for p := dir; ; p = filepath.Dir(p) {
		var s unix.Stat_t
		if e := unix.Lstat(p, &s); e != nil {
			problems = append(problems, fmt.Sprintf("%s: %s: %v", where, p, e))
			break
		}
		switch {
		case s.Mode&unix.S_IFMT == unix.S_IFLNK:
			problems = append(problems, fmt.Sprintf("%s: %s is a symlink. Protected fixtures open every path component with O_NOFOLLOW and refuse it with checkpoint.ErrRecoveryRequired (\"checkpoint store requires exact protected artifacts\")", where, p))
		case s.Uid != 0 && s.Uid != uint32(euid):
			problems = append(problems, fmt.Sprintf("%s: %s is owned by uid %d, neither root nor the test user (uid %d). Protected fixtures refuse it with checkpoint.ErrRecoveryRequired (\"checkpoint store requires exact protected artifacts\")", where, p, s.Uid, euid))
		case s.Mode&0o022 != 0:
			problems = append(problems, fmt.Sprintf("%s: %s has mode %#o, which is group- or other-writable. Protected fixtures refuse it with checkpoint.ErrRecoveryRequired (\"checkpoint store requires exact protected artifacts\"); "+
				"use a directory whose every ancestor is writable only by its owner, such as a tmpfs /root with TMPDIR=/root/tmp", where, p, s.Mode&0o7777))
		}
		if p == "/" {
			break
		}
	}
	if st.Flags&unix.ST_NOEXEC != 0 {
		problems = append(problems, fmt.Sprintf("%s: the %s filesystem is mounted noexec, so fixtures that run helper programs from the test directory fail with \"permission denied\"; mount it with exec", where, fs))
	}
	fd, e := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if e == unix.EACCES || e == unix.EPERM {
		problems = append(problems, fmt.Sprintf("%s: not writable by the test user (uid %d): %v", where, euid, e))
	} else if e != nil {
		problems = append(problems, fmt.Sprintf("%s: the %s filesystem does not support O_TMPFILE (%v). The host journals publish records through an O_TMPFILE inode and linkat, so their fixtures cannot run here; use a directory on tmpfs, ext4 or XFS (t.TempDir uses GOTMPDIR instead of TMPDIR when it is set)", where, fs, e))
	} else {
		unix.Close(fd)
	}
	return problems
}

func filesystemName(magic int64) string {
	switch magic {
	case unix.TMPFS_MAGIC:
		return "tmpfs"
	case unix.OVERLAYFS_SUPER_MAGIC:
		return "overlayfs"
	case unix.EXT4_SUPER_MAGIC:
		return "ext4"
	case unix.XFS_SUPER_MAGIC:
		return "xfs"
	case unix.BTRFS_SUPER_MAGIC:
		return "btrfs"
	}
	return fmt.Sprintf("0x%x", magic)
}

// requireRoot skips a fixture that needs Linux root for a reason the caller
// names. A non-root run therefore reports these fixtures as skipped instead of
// failing them, or passing them vacuously when an expected refusal is really
// the permission error.
func requireRoot(t testing.TB, why string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skipf("requires Linux root: %s (see %s)", why, hostruntimeTestEnvironmentDoc)
	}
}

// requirePoolTransactionLock skips a fixture that takes the persistent network
// transaction lock, which lives in root-owned /run.
func requirePoolTransactionLock(t testing.TB) {
	t.Helper()
	requireRoot(t, "persistent network setup takes the transaction lock /run/agents-cloud-helper-network.lock, which only root can create")
}

// requireRootOwnedNamespace skips a fixture whose verifier reads through the
// protected profile namespace (trusted), which requires every path component
// to be owned by uid 0.
func requireRootOwnedNamespace(t testing.TB) {
	t.Helper()
	requireRoot(t, "collected checkpoint history is read through the protected namespace, which requires every path component to be owned by uid 0")
}

func TestHostruntimeTestEnvironmentNamesProblems(t *testing.T) {
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "bad-id"), []byte("not-hex\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	if p := machineIDProblem(filepath.Join(dir, "missing")); !strings.Contains(p, "machine-id") || !strings.Contains(p, "no such file") {
		t.Fatalf("missing machine-id not named: %q", p)
	}
	if p := machineIDProblem(filepath.Join(dir, "bad-id")); !strings.Contains(p, "32 lowercase hex") {
		t.Fatalf("invalid machine-id not named: %q", p)
	}
	writable := filepath.Join(dir, "shared")
	if e := os.Mkdir(writable, 0o700); e != nil {
		t.Fatal(e)
	}
	if e := unix.Chmod(writable, 0o1777); e != nil {
		t.Fatal(e)
	}
	inner := filepath.Join(writable, "tmp")
	if e := os.Mkdir(inner, 0o700); e != nil {
		t.Fatal(e)
	}
	problems := strings.Join(fixtureDirProblems("TMPDIR", inner, os.Geteuid()), "\n")
	if !strings.Contains(problems, writable+" has mode 01777") || !strings.Contains(problems, "checkpoint store requires exact protected artifacts") {
		t.Fatalf("writable ancestor not named: %q", problems)
	}
	if p := strings.Join(fixtureDirProblems("TMPDIR", dir, os.Geteuid()), "\n"); p != "" {
		t.Fatalf("the accepted test directory is reported: %q", p)
	}
	if p := strings.Join(fixtureDirProblems("HOME", filepath.Join(dir, "nonexistent"), os.Geteuid()), "\n"); !strings.HasPrefix(p, "HOME="+filepath.Join(dir, "nonexistent")+": no such file") {
		t.Fatalf("missing home not named: %q", p)
	}
	if p := strings.Join(fixtureDirProblems("HOME", "", os.Geteuid()), "\n"); !strings.Contains(p, "HOME is not set") {
		t.Fatalf("unset home not named: %q", p)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if p := strings.Join(fixtureDirProblems("TMPDIR", filepath.Join(link, "shared"), os.Geteuid()), "\n"); !strings.Contains(p, link+" is a symlink") {
		t.Fatalf("symlinked ancestor not named: %q", p)
	}
}
