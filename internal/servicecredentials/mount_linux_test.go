//go:build linux

package servicecredentials

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Run in a child mount namespace; never mount over the real service credential directory.
func TestCredentialReadOnlyMount(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_CREDENTIAL_MOUNT_CHILD") != "1" {
		if os.Geteuid() != 0 {
			t.Skip("requires Linux root and mount capability")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestCredentialReadOnlyMount$", "-test.v")
		cmd.Env = append(os.Environ(), "AGENTS_CLOUD_CREDENTIAL_MOUNT_CHILD=1")
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("isolated mount test: %v: %s", e, out)
		}
		if strings.Contains(string(out), "SKIP:") {
			t.Skip("child lacks mount namespace capability")
		}
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e := unix.Unshare(unix.CLONE_NEWNS); e != nil {
		if errors.Is(e, unix.EPERM) {
			t.Skip("mount namespace capability unavailable")
		}
		t.Fatal(e)
	}
	if e := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); e != nil {
		t.Fatal(e)
	}
	dir, e := os.MkdirTemp("/run", "credential-mount-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=65536,mode=0700"); e != nil {
		t.Fatal(e)
	}
	defer unix.Unmount(dir, 0)
	path := filepath.Join(dir, "publication-credentials.json")
	if e = os.WriteFile(path, []byte("fixture"), 0400); e != nil {
		t.Fatal(e)
	}
	large := filepath.Join(dir, "large")
	if e = os.WriteFile(large, []byte(strings.Repeat("x", 16385)), 0400); e != nil {
		t.Fatal(e)
	}
	if e = unix.Mount("", dir, "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""); e != nil {
		t.Fatal(e)
	}
	b, e := readFile(path)
	if e != nil || string(b) != "fixture" {
		t.Fatal("read-only root credential", e)
	}
	if _, e = readFile(large); e == nil {
		t.Fatal("oversized credential accepted")
	}
}
