package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeHelperProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned release and helper group")
	}
	// Switching the filesystem GID can reset dumpability for the entire
	// process. Restoring the thread's GID does not restore procfs access
	// for children of later tests. Keep that transition in its own process.
	const fixture = "SHAPEBOX_TEST_HELPER_FSGID"
	if os.Getenv(fixture) != "1" {
		cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.v", "-test.run=^TestUpgradeHelperProcess$", "-test.timeout=60s")
		cmd.Env = []string{fixture + "=1", "TMPDIR=" + t.TempDir()}
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestUpgradeHelperProcess (") {
			t.Fatalf("isolated helper process fixture: %v\n%s", err, output)
		}
		return
	}
	binary, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	digest := hash(binary)
	base := t.TempDir()
	dir := filepath.Join(base, digest)
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node-agent")
	if err := os.WriteFile(path, binary, 0555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0555); err != nil {
		t.Fatal(err)
	}
	releases, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer releases.Close()
	fd := int(releases.Fd())
	start := func(gid uint32) *exec.Cmd {
		cmd := exec.Command(path, "30")
		cmd.Args[0] = "sleep"
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Gid: gid}}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		return cmd
	}
	ctx := t.Context()
	child := start(GID)
	pid := child.Process.Pid
	// Match the helper group only on the observing thread so procfs
	// permits the executable read without a privileged container.
	observe := func(ctx context.Context, pid int, d string) (upgradeHelperProcess, error) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		old, err := unix.SetfsgidRetGid(int(GID))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if prev, err := unix.SetfsgidRetGid(old); err != nil || prev != int(GID) {
				t.Fatalf("fixture group: %d %v", prev, err)
			}
		}()
		sample, err := observeUpgradeHelper(ctx, fd, pid, d)
		if err == nil {
			owner := func(_ context.Context, got int) bool { return got == pid }
			if !sample.holdsFleet(ctx, owner) || sample.holdsFleet(ctx, func(context.Context, int) bool { return false }) {
				t.Fatal("wrong fleet owner decision")
			}
			changed := sample
			changed.start++
			if changed.holdsFleet(ctx, owner) {
				t.Fatal("accepted changed process start")
			}
			changed = sample
			changed.executable.Ino++
			if changed.holdsFleet(ctx, owner) {
				t.Fatal("accepted changed executable")
			}
			review, cancel := context.WithCancel(ctx)
			defer cancel()
			if sample.holdsFleet(review, func(context.Context, int) bool { cancel(); return true }) {
				t.Fatal("accepted cancellation during holder scan")
			}
		}
		return sample, err
	}
	got, err := observe(ctx, pid, digest)
	var installed unix.Stat_t
	if unix.Stat(path, &installed) != nil || got.executable != interruptedStamp(installed) {
		t.Fatal("lost installed executable identity")
	}
	if err != nil || got.pid != pid || got.digest != digest || got.start == 0 {
		t.Fatalf("helper observation %+v %v", got, err)
	}
	refuse := func(ctx context.Context, pid int, d string) {
		t.Helper()
		if got, err := observe(ctx, pid, d); err != ErrRecoveryRequired || got != (upgradeHelperProcess{}) {
			t.Fatalf("unexpected process %+v %v", got, err)
		}
	}
	refuse(ctx, start(0).Process.Pid, digest)
	refuse(ctx, pid, strings.Repeat("a", 64))
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(canceled, pid, digest)
	if err := os.Rename(path, filepath.Join(base, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, binary, 0555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0555); err != nil {
		t.Fatal(err)
	}
	if _, err := interruptedAgent(ctx, fd, digest, true); err != nil {
		t.Fatal(err)
	}
	refuse(ctx, pid, digest)
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	child.Wait()
	refuse(ctx, pid, digest)
}
