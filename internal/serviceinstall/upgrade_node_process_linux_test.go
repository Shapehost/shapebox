package serviceinstall

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// In the disposable unit container the node account can inspect its own
// child via procfs without extra capabilities. Root alone stages and
// replaces the executable. No system service or host cgroup is involved.
func TestUpgradeNodeProcess(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires disposable Linux node probe stage")
	}
	if digest := os.Getenv("SHAPEBOX_TEST_NODE_DIGEST"); digest != "" {
		checkNodeProcess(t, digest)
		return
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires root to stage node executable")
	}
	binary, err := os.Executable()
	journalOK(t, err)
	dir, err := os.MkdirTemp(filepath.Dir(binary), "node-releases-")
	journalOK(t, err)
	defer func() { journalOK(t, os.RemoveAll(dir)) }()
	journalOK(t, os.Chmod(dir, 0755))
	body, err := os.ReadFile("/bin/sleep")
	journalOK(t, err)
	digest := hash(body)
	release := filepath.Join(dir, digest)
	journalOK(t, os.Mkdir(release, 0755))
	journalOK(t, os.Chmod(release, 0755))
	path := filepath.Join(release, "node-agent")
	replacement := filepath.Join(dir, "replacement")
	for _, name := range []string{path, replacement} {
		journalOK(t, os.WriteFile(name, body, 0555))
		journalOK(t, os.Chmod(name, 0555))
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestUpgradeNodeProcess$", "-test.timeout=15s")
	cmd.Dir = dir
	cmd.Env = []string{"SHAPEBOX_TEST_NODE_PROBE=1", "SHAPEBOX_TEST_NODE_DIGEST=" + digest}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: UID, Gid: GID, Groups: []uint32{}}}
	cmd.Stderr = os.Stderr
	request, err := cmd.StdoutPipe()
	journalOK(t, err)
	reply, err := cmd.StdinPipe()
	journalOK(t, err)
	journalOK(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	var signal [1]byte
	if _, err := io.ReadFull(request, signal[:]); err != nil || signal[0] != '!' {
		rest, _ := io.ReadAll(io.LimitReader(request, 4096))
		t.Fatalf("node observer failed before replacement: %v %s%s", err, signal[:], rest)
	}
	journalOK(t, os.Rename(replacement, path))
	_, err = reply.Write(signal[:])
	journalOK(t, err)
	journalOK(t, reply.Close())
	out, err := io.ReadAll(io.LimitReader(request, 4096))
	journalOK(t, err)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("node observer failed after replacement: %v %s", err, out)
	}
}

func checkNodeProcess(t *testing.T, digest string) {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 || os.Geteuid() != int(UID) || os.Getegid() != int(GID) || !validHash(digest) {
		t.Fatal("unexpected node identity or release pin")
	}
	releases, err := os.Open(".")
	journalOK(t, err)
	defer releases.Close()
	fd := int(releases.Fd())
	path := filepath.Join(digest, "node-agent")
	start := func() *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), path, "20")
		cmd.Args[0] = "sleep"
		journalOK(t, cmd.Start())
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		return cmd
	}
	refuse := func(pid int, pin string, uid uint32) {
		t.Helper()
		got, err := observeUpgradeProcess(t.Context(), fd, pid, pin, uid)
		if err != ErrRecoveryRequired || got != (upgradeHelperProcess{}) {
			t.Fatalf("unexpected node observation %+v %v", got, err)
		}
	}
	child := start()
	pid := child.Process.Pid
	got, err := observeUpgradeProcess(t.Context(), fd, pid, digest, UID)
	var installed unix.Stat_t
	journalOK(t, unix.Stat(path, &installed))
	if err != nil || !got.pinned() || got.pid != pid || got.digest != digest || got.executable != interruptedStamp(installed) {
		t.Fatalf("missing node executable identity %+v %v", got, err)
	}
	refuse(pid, digest, 0)
	refuse(pid, strings.Repeat("a", 64), UID)
	// Test exit while the installed path still names the correct file.
	exited := start()
	journalOK(t, exited.Process.Kill())
	_ = exited.Wait()
	refuse(exited.Process.Pid, digest, UID)

	_, err = os.Stdout.WriteString("!")
	journalOK(t, err)
	var signal [1]byte
	if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != '!' {
		t.Fatal("missing replacement signal", err)
	}
	replaced, err := interruptedAgent(t.Context(), fd, digest, true)
	if err != nil || replaced[1].Ino == got.executable.Ino {
		t.Fatal("expected a byte-identical new executable", err)
	}
	refuse(pid, digest, UID)
	journalOK(t, child.Process.Signal(syscall.Signal(0)))
}
