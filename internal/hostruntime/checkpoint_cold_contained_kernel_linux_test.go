//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestColdContainedKernelLeafKillAndReplay(t *testing.T) {
	parent := os.Getenv("SHAPEBOX_CONTAINED_TEST_CGROUP_PARENT")
	if parent == "" {
		t.Skip("explicit isolated cgroup parent required")
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		t.Fatal("root and absolute parent required")
	}
	fd, e := openOwnershipPath(parent, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	var fs unix.Statfs_t
	_, st, e := ownershipObjectFD(fd)
	if e != nil || st.Uid != 0 || st.Mode&0022 != 0 || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Fatal("unsafe parent")
	}
	path, e := os.MkdirTemp(parent, "contained-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(path)
	leaf, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer leaf.Close()
	identity, _, e := ownershipObjectFD(int(leaf.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/bin/sleep", "60")
	if e = bindRuntimeCgroup(cmd, leaf); e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	if pop, e := containedPopulated(int(leaf.Fd())); e != nil || !pop {
		t.Fatal("child not atomically contained", e)
	}
	wrong := identity
	wrong.Inode++
	issued := 0
	if e = killContainedLeaf(context.Background(), leaf, wrong, func() error { issued++; return nil }); e == nil || issued != 0 {
		t.Fatal("changed inode accepted", e)
	}
	nested := filepath.Join(path, "foreign-child")
	if e = os.Mkdir(nested, 0700); e != nil {
		t.Fatal(e)
	}
	if e = killContainedLeaf(context.Background(), leaf, identity, func() error { issued++; return nil }); e == nil || issued != 0 {
		t.Fatal("child cgroup accepted", e)
	}
	if e = os.Remove(nested); e != nil {
		t.Fatal(e)
	}
	stop := errors.New("after successful kill, before durable issuance")
	if e = killContainedLeaf(context.Background(), leaf, identity, func() error { issued++; return stop }); !errors.Is(e, stop) {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("owned child did not exit")
	}
	if e = killContainedLeaf(context.Background(), leaf, identity, func() error { issued++; return nil }); e != nil {
		t.Fatal("exact empty leaf replay", e)
	}
	if issued != 2 {
		t.Fatal("issuance callbacks", issued)
	}
	if pop, e := containedPopulated(int(leaf.Fd())); e != nil || pop {
		t.Fatal("leaf not drained", e)
	}
}
