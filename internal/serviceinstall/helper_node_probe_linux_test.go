package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
)

// Run in a disposable Linux container with private /run and a protected
// root TMPDIR. The node must be able to execute this test binary and
// the root-owned CLI at /tmp/shapebox.
func TestHelperNodeProbe(t *testing.T) {
	const opt = "SHAPEBOX_TEST_NODE_PROBE"
	if os.Getenv(opt) != "1" {
		t.Skip("requires disposable Linux helper and node identities")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if socket := os.Getenv("SHAPEBOX_TEST_NODE_SOCKET"); socket != "" {
		groups, err := os.Getgroups()
		if err != nil || len(groups) != 0 || os.Geteuid() != int(UID) || os.Getegid() != int(GID) {
			t.Fatal("unexpected node credentials", groups, err)
		}
		if _, err := localhelper.ProbeProcess(ctx, socket, os.Getpid()); err == nil {
			t.Fatal("accepted node PID as helper")
		}
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		got, err := localhelper.ProbeProcess(ctx, socket, os.Getppid())
		if err != nil || !validStoppedProbe(got, before, time.Now(), boot, os.Getenv("SHAPEBOX_TEST_NODE_DATA")) {
			t.Fatal("missing helper observation", err)
		}
		return
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 {
		t.Fatal("run the fixture as root under a container init or shell")
	}
	t.Setenv("NOTIFY_SOCKET", "")
	defer hostruntime.SetVMMExitReporter(nil)
	const run = "/run/shapebox-helper"
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Remove(run); err != nil {
			t.Error(err)
		}
	}()
	if err := os.Chown(run, 0, int(GID)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(run, 0750); err != nil {
		t.Fatal(err)
	}

	data := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(data, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	kernel := []byte("fixture")
	preflight := installer.Config{DataDir: data, MinMemoryBytes: 1, MinDiskBytes: 1,
		Artifacts: []installer.Artifact{{Kind: "kernel", Path: write("kernel", kernel), SHA256: hash(kernel)}}}
	uid := UID
	cfg := localhelper.Config{SocketPath: filepath.Join(run, "helper.sock"), SocketGID: GID,
		AllowedUID: &uid, PreflightConfigFile: write("preflight.json", upgradeJSON(t, preflight))}
	done := make(chan error, 1)
	go func() { done <- localhelper.Serve(ctx, cfg); close(done) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error("helper shutdown", err)
		}
		if _, err := os.Lstat(cfg.SocketPath); !os.IsNotExist(err) {
			t.Error("helper socket left behind", err)
		}
	}()
	for {
		if st, err := os.Lstat(cfg.SocketPath); err == nil && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm() == 0660 {
			stat := st.Sys().(*syscall.Stat_t)
			if stat.Uid == 0 && stat.Gid == GID {
				break
			}
		}
		select {
		case err := <-done:
			t.Fatal("helper exited before listening", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := localhelper.ProbeProcess(ctx, cfg.SocketPath, os.Getpid()); err == nil || ctx.Err() != nil {
		t.Fatal("expected prompt refusal of the root client", err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestHelperNodeProbe$", "-test.timeout=15s")
	cmd.Dir = "/"
	cmd.Env = []string{opt + "=1", "SHAPEBOX_TEST_NODE_SOCKET=" + cfg.SocketPath, "SHAPEBOX_TEST_NODE_DATA=" + data}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: UID, Gid: GID, Groups: []uint32{}}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node probe failed: %v\n%s", err, out)
	}

	// Exercise the real CLI and launcher against the same helper. Keep the
	// descriptor open across refusals and require a fresh observation after.
	cli, err := os.OpenFile("/tmp/shapebox", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(cli.Fd()), &st); err != nil || st.Mode != syscall.S_IFREG|0555 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		t.Fatal("expected a root-owned 0555 CLI", err)
	}
	pid := os.Getpid()
	if err := cli.Chmod(0775); err != nil {
		t.Fatal(err)
	}
	if _, err := runUpgradeNodeProbe(ctx, pid, cli); err != ErrRecoveryRequired {
		t.Fatal("accepted a group-writable CLI")
	}
	if err := cli.Chmod(0555); err != nil {
		t.Fatal(err)
	}
	if _, err := runUpgradeNodeProbe(ctx, pid+1, cli); err == nil || ctx.Err() != nil {
		t.Fatal("expected prompt refusal of a different helper PID", err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := runUpgradeNodeProbe(stopped, pid, cli); err == nil {
		t.Fatal("accepted a canceled CLI probe")
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	got, err := runUpgradeNodeProbe(ctx, pid, cli)
	if err != nil || !validStoppedProbe(got, before, time.Now(), boot, data) {
		t.Fatal("invalid CLI observation", err)
	}
	s := got.Snapshot
	if !reflect.DeepEqual(s, installer.Snapshot{ObservedAt: s.ObservedAt, BootID: boot, DataDir: data, Status: s.Status}) {
		t.Fatal("unexpected host details in CLI observation")
	}
}
