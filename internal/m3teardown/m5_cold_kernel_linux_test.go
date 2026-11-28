//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestColdAttachOnTheKernel: the post-reset form's read-only attach,
// archive and detach on a real kernel, over a small XFS made as data-fs made
// the lab XFS (mkfs -K -m reflink=1,crc=1, mounted rw,prjquota) and holding
// what the shape reads: a journal file, a stale Unix socket, a character
// device node and a large file. Two variants: the filesystem cleanly
// unmounted, and its log left dirty (xfs_io's shutdown, as a host reset
// leaves a mounted XFS). For each:
//
//   - losetup --find --show --read-only gives a device whose sysfs ro is 1;
//   - for the dirty log, a plain read-only mount of that device refuses
//     (a read-only device cannot replay the log), and so does one without
//     prjquota (the quota state must match the superblock's on a read-only
//     device): the two reasons coldMountOptions carries norecovery and
//     prjquota;
//   - mountReadOnly with coldMountOptions mounts it, and mountinfo shows
//     what coldMountOK requires;
//   - every file reads back byte for byte (the archive copy), a write, a
//     create and a chmod refuse with EROFS, the socket refuses a connection
//     (ECONNREFUSED: the probe's idle answer on a read-only mount), and the
//     device node cannot be opened (nodev);
//   - umount and losetup -d leave no mount and no loop device backed by the
//     image, and the image's bytes are exactly what they were before the
//     attach: nothing was written, not even a log record.
//
// It needs root, loop devices, XFS and xfsprogs: the runbook runs it on the
// Mac's Colima only, in one --privileged container (M5_COLD_KERNEL=1).
func TestColdAttachOnTheKernel(t *testing.T) {
	if os.Getenv("M5_COLD_KERNEL") != "1" {
		t.Skip("set M5_COLD_KERNEL=1 in a privileged container with xfsprogs (runbook M-C post-reset route, tests)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	for _, dirty := range []bool{false, true} {
		name := "clean"
		if dirty {
			name = "dirty log"
		}
		t.Run(name, func(t *testing.T) { coldKernelRun(t, dirty) })
	}
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func loopsFor(t *testing.T, image string) []string {
	t.Helper()
	out := strings.TrimSpace(sh(t, "/usr/sbin/losetup", "-j", image))
	var devs []string
	for _, line := range strings.Split(out, "\n") {
		if d, _, ok := strings.Cut(line, ":"); ok && d != "" {
			devs = append(devs, d)
		}
	}
	return devs
}

func mountAt(t *testing.T, point string) []LabMount {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseMountinfo(string(b))
	if err != nil {
		t.Fatal(err)
	}
	var out []LabMount
	for _, m := range entries {
		if m.Point == point {
			out = append(out, m.LabMount)
		}
	}
	return out
}

func coldKernelRun(t *testing.T, dirty bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dir := t.TempDir()
	image, point := filepath.Join(dir, "workspace.xfs"), filepath.Join(dir, "m5-desktop-runtime")
	if err := os.Mkdir(point, 0o700); err != nil {
		t.Fatal(err)
	}
	// A fully allocated image, as data-fs made it (smaller).
	f, err := os.OpenFile(image, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Fallocate(int(f.Fd()), 0, 0, 512<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	sh(t, "mkfs.xfs", "-q", "-K", "-m", "reflink=1,crc=1", "-L", "m5-lab", image)
	rw := strings.TrimSpace(sh(t, "/usr/sbin/losetup", "--find", "--show", image))
	sh(t, "/usr/bin/mount", "-t", "xfs", "-o", "rw,prjquota", rw, point)
	// What the shape reads.
	files := map[string][]byte{
		"service-install/complete.json": []byte(`{"version":1}`),
		"workspace/fleet/833f57058976630f998b5fa73aa01e71/persistent-checkpoints/7faf37bd7b187cfb0e5e26c2032c681f.suspend-intent.json": []byte(w3ppSuspendCommand),
		"workspace/jail/checkpoint-1189de3d0c794ec624593da772dc2cd2-state.bin":                                                         bytes.Repeat([]byte{7}, 14749),
		"workspace/jail/memory.bin": bytes.Repeat([]byte("guest memory"), 1<<20),
	}
	for rel, body := range files {
		p := filepath.Join(point, rel)
		if err = os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Mkdir(filepath.Join(point, "workspace/fleet/833f57058976630f998b5fa73aa01e71/checkpoint-captures"), 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(point, "workspace/jail/api.socket")
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Bound through an O_PATH handle on its directory: the host path may be
	// longer than sun_path (as socketRefuses connects).
	dfd, err := unix.Open(filepath.Dir(sock), unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Bind(s, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/%s", dfd, filepath.Base(sock))}); err != nil {
		t.Fatal(err)
	}
	unix.Close(dfd)
	unix.Close(s)
	kvm := filepath.Join(point, "workspace/jail/kvm")
	if err = unix.Mknod(kvm, unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))); err != nil { // /dev/null's numbers: openable unless nodev
		t.Fatal(err)
	}
	if dirty {
		// Flush the data, then shut the filesystem down without an unmount
		// record, as a host reset leaves the mounted lab XFS.
		unix.Sync()
		sh(t, "xfs_io", "-x", "-c", "shutdown -f", point)
	}
	sh(t, "/usr/bin/umount", point)
	sh(t, "/usr/sbin/losetup", "-d", rw)
	before := fileSHA(t, image)
	if out, err := exec.Command("xfs_logprint", "-t", image).CombinedOutput(); err == nil {
		// Recorded, not asserted: the refused recovery mount below is the proof.
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "state:") {
				t.Logf("dirty=%v xfs_logprint: %s", dirty, strings.TrimSpace(line))
			}
		}
	}

	// The post-reset attach.
	dev, err := attachReadOnly(ctx, image)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			exec.Command("/usr/bin/umount", point).Run()
			exec.Command("/usr/sbin/losetup", "-d", dev).Run()
		}
	}()
	if !coldLoopDevice.MatchString(dev) {
		t.Fatalf("losetup printed %q", dev)
	}
	ro, err := os.ReadFile("/sys/block/" + filepath.Base(dev) + "/ro")
	if err != nil || strings.TrimSpace(string(ro)) != "1" {
		t.Fatalf("loop ro %q %v", ro, err)
	}
	if got := loopsFor(t, image); len(got) != 1 || got[0] != dev {
		t.Fatalf("loops for the image %v", got)
	}
	if dirty {
		// Why norecovery: a read-only device cannot replay the dirty log.
		if out, err := exec.Command("/usr/bin/mount", "-t", "xfs", "-o", "ro,prjquota", dev, point).CombinedOutput(); err == nil {
			exec.Command("/usr/bin/umount", point).Run()
			t.Fatalf("a read-only mount with log recovery succeeded on a read-only device with a dirty log: %s", out)
		}
	}
	// Why prjquota: the quota state of a read-only device cannot change.
	if out, err := exec.Command("/usr/bin/mount", "-t", "xfs", "-o", "ro,norecovery,nodev,nosuid,noexec", dev, point).CombinedOutput(); err == nil {
		exec.Command("/usr/bin/umount", point).Run()
		t.Fatalf("a read-only mount without the superblock's quota succeeded: %s", out)
	}
	if err = mountReadOnly(ctx, dev, point); err != nil {
		t.Fatal(err)
	}
	mnt := mountAt(t, point)
	if len(mnt) != 1 || !coldMountOK(mnt[0], dev) {
		t.Fatalf("mountinfo %+v", mnt)
	}
	// The archive: every file byte for byte.
	archive := filepath.Join(dir, "lab-fs")
	for rel, body := range files {
		got, err := os.ReadFile(filepath.Join(point, rel))
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("%s reads back differently: %v", rel, err)
		}
		out := filepath.Join(archive, rel)
		os.MkdirAll(filepath.Dir(out), 0o700)
		if err = os.WriteFile(out, got, 0o600); err != nil {
			t.Fatal(err)
		}
		if fileSHA(t, out) != fileSHA(t, filepath.Join(point, rel)) {
			t.Fatalf("archive copy of %s differs", rel)
		}
	}
	if names, err := readNames(filepath.Join(point, "workspace/fleet/833f57058976630f998b5fa73aa01e71/checkpoint-captures")); err != nil || len(names) != 0 {
		t.Fatalf("capture dir %v %v", names, err)
	}
	// Nothing can be written.
	if err = os.WriteFile(filepath.Join(point, "service-install/complete.json"), []byte("x"), 0o600); !errors.Is(err, unix.EROFS) {
		t.Fatalf("a write: %v", err)
	}
	if err = os.Mkdir(filepath.Join(point, "abandoned-w3pp-e4-cold"), 0o700); !errors.Is(err, unix.EROFS) {
		t.Fatalf("a mkdir: %v", err)
	}
	if err = os.Chmod(filepath.Join(point, "service-install"), 0o755); !errors.Is(err, unix.EROFS) {
		t.Fatalf("a chmod: %v", err)
	}
	if err = os.Rename(filepath.Join(point, "workspace/fleet"), filepath.Join(point, "fleet")); !errors.Is(err, unix.EROFS) {
		t.Fatalf("a rename (02q): %v", err)
	}
	// The stale socket refuses (the idle probe's answer), the device node
	// cannot be opened.
	st, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*unix.Stat_t)
	if err = socketRefuses(specialProbe{path: sock, kind: kindSocket, dev: uint64(sys.Dev), ino: sys.Ino}); err != nil {
		t.Fatalf("the stale socket on the read-only mount: %v", err)
	}
	if fd, err := unix.Open(kvm, unix.O_RDONLY, 0); err == nil {
		unix.Close(fd)
		t.Fatal("a device node opened on the nodev mount")
	}
	// The release: unmount, detach, nothing left, the image unchanged.
	sh(t, "/usr/bin/umount", point)
	if len(mountAt(t, point)) != 0 {
		t.Fatal("still mounted")
	}
	sh(t, "/usr/sbin/losetup", "-d", dev)
	released = true
	if got := loopsFor(t, image); len(got) != 0 {
		t.Fatalf("loops after the detach %v", got)
	}
	if _, err := os.Stat("/sys/block/" + filepath.Base(dev) + "/loop/backing_file"); err == nil {
		t.Fatalf("%s still has a backing file", dev)
	}
	if after := fileSHA(t, image); after != before {
		t.Fatalf("the image changed: %s -> %s", before, after)
	}
	if names, err := readNames(point); err != nil || len(names) != 0 {
		t.Fatalf("the mount point is not empty after the release: %v %v", names, err)
	}
	// Then removal frees it (09d).
	if err = os.Remove(image); err != nil {
		t.Fatal(err)
	}
	t.Logf("dirty=%v: attach %s, mount %+v; image %s unchanged", dirty, dev, mnt[0], before[:12])
}
