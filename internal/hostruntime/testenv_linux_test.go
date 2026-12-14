//go:build linux

package hostruntime

import (
	"flag"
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
//
// It exits 2 only for a run of the whole package. A run that selects tests
// with -run or lists them with -list gets the same report as a warning and
// continues: the selected tests may need none of these preconditions (the
// source guards such as TestOwnerLock* need none), and any that do still fail
// on their own. Test failures always keep m.Run's status.
func TestMain(m *testing.M) {
	flag.Parse()
	if problems := hostruntimeTestEnvironmentProblems(); len(problems) > 0 {
		selected := selectsTests()
		prefix := "hostruntime tests"
		if selected {
			prefix = "hostruntime tests: warning"
		}
		fmt.Fprintf(os.Stderr, "%s: the test environment does not meet %d precondition(s); see %s\n", prefix, len(problems), hostruntimeTestEnvironmentDoc)
		for _, p := range problems {
			fmt.Fprintf(os.Stderr, "  - %s\n", p)
		}
		if !selected {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "  continuing because -test.run or -test.list selects tests; a selected test that needs a missing precondition fails on its own")
	}
	installCheckpointColdFixtureFallback()
	code := m.Run()
	if n := checkpointColdCopyFallbacks.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "hostruntime tests: FICLONE is unsupported in the test workspace; cold fixtures byte-copied %d disk(s) (see %s)\n", n, hostruntimeTestEnvironmentDoc)
	}
	os.Exit(code)
}

// selectsTests reports whether the run names its tests (-test.run) or only
// lists them (-test.list), rather than running the whole package.
func selectsTests() bool {
	for _, name := range []string{"test.run", "test.list"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return true
		}
	}
	return false
}

// hostruntimeTestEnvironmentProblems names every unmet precondition that
// affects fixtures regardless of the test user. Root-only fixtures check
// requireRoot themselves.
func hostruntimeTestEnvironmentProblems() []string {
	var problems []string
	if p := testProcessProblem(os.Getpid()); p != "" {
		problems = append(problems, p)
	}
	if p := machineIDProblem("/etc/machine-id"); p != "" {
		problems = append(problems, p)
	}
	for _, d := range fixtureParents() {
		problems = append(problems, fixtureDirProblems(d.source, d.dir, os.Geteuid(), d.tmpfile)...)
	}
	return problems
}

// Several fixtures call ownershipProcess on the test process itself.
// parseOwnershipProcessStat rejects PID 1 even when procfs is readable.
func testProcessProblem(pid int) string {
	if pid == 1 {
		return "the test binary is PID 1. Process identity checks refuse it with \"smoke recovery required\". Run the binary as a child process (docker run --init)"
	}
	return ""
}

// fixtureParent is a directory fixtures are created under. tmpfile marks the
// t.TempDir parents (GOTMPDIR, TMPDIR): the journal fixtures that need
// O_TMPFILE live there. The HOME and SHAPEBOX_CHECKPOINT_TEST_PARENT fixtures
// do not use O_TMPFILE; a root run of every one of them with HOME on overlayfs
// gave the same results as on tmpfs, so requiring it there would refuse a
// working environment.
type fixtureParent struct {
	source, dir string
	tmpfile     bool
}

// fixtureParents lists, once each, the directories fixtures are created under:
//   - t.TempDir uses GOTMPDIR when it is set (testing's TempDir calls
//     os.MkdirTemp(os.Getenv("GOTMPDIR"), ...)) and os.TempDir (TMPDIR)
//     otherwise; some fixtures use os.TempDir directly;
//   - the checkpoint projection, backend, cleanup and disposal fixtures use
//     SHAPEBOX_CHECKPOINT_TEST_PARENT, or the home directory when it is unset;
//   - the qualification provenance fixture always uses the home directory.
func fixtureParents() []fixtureParent {
	var out []fixtureParent
	seen := map[string]bool{}
	add := func(source, dir string, tmpfile bool) {
		if !seen[dir] {
			seen[dir] = true
			out = append(out, fixtureParent{source, dir, tmpfile})
		}
	}
	if v := os.Getenv("GOTMPDIR"); v != "" {
		add("GOTMPDIR", v, true)
	}
	add("TMPDIR", os.TempDir(), true)
	if v := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT"); v != "" {
		add("SHAPEBOX_CHECKPOINT_TEST_PARENT", v, false)
	}
	if home, e := os.UserHomeDir(); e != nil {
		out = append(out, fixtureParent{"HOME", "", false})
	} else {
		add("HOME", home, false)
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
// names the variable that selected it. O_TMPFILE support is required only when
// tmpfile is set; without it the directory must still be writable.
func fixtureDirProblems(source, dir string, euid int, tmpfile bool) []string {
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
	} else if e != nil && tmpfile {
		problems = append(problems, fmt.Sprintf("%s: the %s filesystem does not support O_TMPFILE (%v). The host journals publish records through an O_TMPFILE inode and linkat, so their fixtures cannot run here; use a directory on tmpfs, ext4 or XFS (t.TempDir uses GOTMPDIR instead of TMPDIR when it is set)", where, fs, e))
	} else if e != nil {
		// O_TMPFILE is unsupported here but not needed: check writability
		// directly.
		if e = unix.Faccessat(unix.AT_FDCWD, dir, unix.W_OK|unix.X_OK, unix.AT_EACCESS); e != nil {
			problems = append(problems, fmt.Sprintf("%s: not writable by the test user (uid %d): %v", where, euid, e))
		}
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
	requireRoot(t, "persistent network setup takes the transaction lock /run/shapebox-helper-network.lock, which only root can create")
}

// requireRootOwnedNamespace skips a fixture whose verifier reads through the
// protected profile namespace (trusted), which requires every path component
// to be owned by uid 0.
func requireRootOwnedNamespace(t testing.TB) {
	t.Helper()
	requireRoot(t, "collected checkpoint history is read through the protected namespace, which requires every path component to be owned by uid 0")
}

func TestHostruntimeTestEnvironmentNamesProblems(t *testing.T) {
	if p := testProcessProblem(1); !strings.Contains(p, "PID 1") || !strings.Contains(p, "smoke recovery required") || !strings.Contains(p, "--init") {
		t.Fatalf("PID 1 diagnosis or remedy missing: %q", p)
	}
	if p := testProcessProblem(2); p != "" {
		t.Fatalf("child process reported as PID 1: %q", p)
	}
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
	problems := strings.Join(fixtureDirProblems("TMPDIR", inner, os.Geteuid(), true), "\n")
	if !strings.Contains(problems, writable+" has mode 01777") || !strings.Contains(problems, "checkpoint store requires exact protected artifacts") {
		t.Fatalf("writable ancestor not named: %q", problems)
	}
	if p := strings.Join(fixtureDirProblems("TMPDIR", dir, os.Geteuid(), true), "\n"); p != "" {
		t.Fatalf("the accepted test directory is reported: %q", p)
	}
	if p := strings.Join(fixtureDirProblems("HOME", filepath.Join(dir, "nonexistent"), os.Geteuid(), false), "\n"); !strings.HasPrefix(p, "HOME="+filepath.Join(dir, "nonexistent")+": no such file") {
		t.Fatalf("missing home not named: %q", p)
	}
	if p := strings.Join(fixtureDirProblems("HOME", "", os.Geteuid(), false), "\n"); !strings.Contains(p, "HOME is not set") {
		t.Fatalf("unset home not named: %q", p)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if p := strings.Join(fixtureDirProblems("TMPDIR", filepath.Join(link, "shared"), os.Geteuid(), true), "\n"); !strings.Contains(p, link+" is a symlink") {
		t.Fatalf("symlinked ancestor not named: %q", p)
	}
}

// TestHostruntimeTestEnvironmentSelectedRunsWarn pins which runs TestMain
// refuses: only a whole-package run, never one that names (-run) or lists
// (-list) its tests.
func TestHostruntimeTestEnvironmentSelectedRunsWarn(t *testing.T) {
	saved := map[string]string{}
	for _, name := range []string{"test.run", "test.list"} {
		saved[name] = flag.Lookup(name).Value.String()
	}
	t.Cleanup(func() {
		for name, v := range saved {
			flag.Set(name, v)
		}
	})
	set := func(run, list string) {
		if flag.Set("test.run", run) != nil || flag.Set("test.list", list) != nil {
			t.Fatal("cannot set test flags")
		}
	}
	set("", "")
	if selectsTests() {
		t.Fatal("a whole-package run is treated as selected")
	}
	set("^TestOwnerLock", "")
	if !selectsTests() {
		t.Fatal("-run is not treated as selected")
	}
	set("", ".*")
	if !selectsTests() {
		t.Fatal("-list is not treated as selected")
	}
}
