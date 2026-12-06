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
// device node and a large file. Three variants: the filesystem cleanly
// unmounted; shut down (xfs_io's shutdown, as a host reset leaves a mounted
// XFS) after everything was written back in place by a freeze, as hours of
// idling did on lab02 ("covered"); and shut down with one more file whose
// metadata only the log holds ("uncovered"). For each:
//
//   - losetup --find --show --read-only gives a device whose sysfs ro is 1;
//   - xfs_logprint -t on that device (labLog) reads the summary: CLEAN with
//     the head at the tail, DIRTY with the head at the tail (covered: what
//     labLogCovered admits), DIRTY with records beyond it (uncovered: what it
//     refuses);
//   - for a dirty log, a plain read-only mount of that device refuses (a
//     read-only device cannot replay the log): why coldMountOptions carries
//     norecovery;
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
	for _, mode := range []string{"clean", "covered", "uncovered"} {
		t.Run(mode, func(t *testing.T) { coldKernelRun(t, mode) })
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

func coldKernelRun(t *testing.T, mode string) {
	dirty := mode != "clean"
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
	late := filepath.Join(point, "workspace/late.json")
	if dirty {
		// Write everything back in place (a freeze quiesces the log, as hours
		// of idling did on lab02 before the reset), then write one more file
		// whose metadata only the log holds, and shut the filesystem down
		// without an unmount record, as a host reset leaves the mounted lab
		// XFS.
		unix.Sync()
		sh(t, "/usr/sbin/fsfreeze", "-f", point)
		sh(t, "/usr/sbin/fsfreeze", "-u", point)
		if mode == "uncovered" {
			if err = os.WriteFile(late, []byte(`{"late":true}`), 0o600); err != nil {
				t.Fatal(err)
			}
			unix.Sync()
		}
		sh(t, "xfs_io", "-x", "-c", "shutdown -f", point)
	}
	sh(t, "/usr/bin/umount", point)
	sh(t, "/usr/sbin/losetup", "-d", rw)
	before := fileSHA(t, image)
	if out, err := exec.Command("xfs_logprint", "-t", image).CombinedOutput(); err == nil {
		// Recorded, not asserted: the refused recovery mount below is the proof.
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "state:") {
				t.Logf("%s: xfs_logprint of the image: %s", mode, strings.TrimSpace(line))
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
	lg, err := labLog(ctx, dev)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: log %+v", mode, lg)
	switch want := map[string]string{"clean": "CLEAN", "covered": "DIRTY", "uncovered": "DIRTY"}[mode]; {
	case lg.State != want:
		t.Fatalf("%s: log state %s, want %s", mode, lg.State, want)
	case labLogCovered(lg) != (mode != "uncovered"):
		t.Fatalf("%s: labLogCovered(%+v) = %v", mode, lg, labLogCovered(lg))
	case mode == "uncovered" && lg.FirstOther == "":
		t.Fatalf("uncovered: no item beyond the superblock named: %+v", lg)
	}
	if dirty {
		// Why norecovery: a read-only device cannot replay the dirty log.
		if out, err := exec.Command("/usr/bin/mount", "-t", "xfs", "-o", "ro", dev, point).CombinedOutput(); err == nil {
			exec.Command("/usr/bin/umount", point).Run()
			t.Fatalf("a read-only mount with log recovery succeeded on a read-only device with a dirty log: %s", out)
		}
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
	if mode == "uncovered" {
		// What only the unreplayed log holds is missing from the norecovery
		// view: why plan refuses a log with records beyond its tail.
		_, err := os.Lstat(late)
		t.Logf("uncovered: a file only the log holds is visible under norecovery: %v (%v)", err == nil, err)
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
	var sys unix.Stat_t
	if err = unix.Lstat(sock, &sys); err != nil {
		t.Fatal(err)
	}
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
	t.Logf("%s: attach %s, mount %+v; image %s unchanged", mode, dev, mnt[0], before[:12])
}

// TestParseLogprint: the summary and every item between the tail and the
// head, from the output xfs_logprint 6.13 printed on the kernel test's images
// (a freeze's covering records; changes not yet written back).
func TestParseLogprint(t *testing.T) {
	covered := "xfs_logprint:\n    data device: 0xffffffffffffffff\n    log device: 0xffffffffffffffff daddr: 524344 length: 131072\n\n    log tail: 16 head: 20 state: <DIRTY>\n\n" +
		"LOG REC AT LSN cycle 1 block 16 (0x1, 0x10)\n============================================================================\n" +
		"TRANS: tid:0x151743bc  #items:2  trans:0x151743bc  q:0xb588fa4fc5c0\nBUF: cnt:2 total:2 a:0x1 len:24 a:0x2 len:384 \n\tBUF:  #regs:2   start blkno:0x0   len:1   bmap size:1   flags:0x9000\n\tSUPER Block Buffer:\n" +
		"LOG REC AT LSN cycle 1 block 18 (0x1, 0x12)\n============================================================================\n" +
		"TRANS: tid:0x657bc379  #items:2  trans:0x657bc379  q:0xb588fa4fc5c0\nBUF: cnt:2 total:2 a:0x1 len:24 a:0x2 len:384 \n\tBUF:  #regs:2   start blkno:0x0   len:1   bmap size:1   flags:0x9000\n\tSUPER Block Buffer:\n"
	lg, err := parseLogprint([]byte(covered))
	if err != nil || lg != (LabLog{Tail: "16", Head: "20", State: "DIRTY", Transactions: 2, SuperblockItems: 2}) || !labLogCovered(lg) {
		t.Fatalf("%+v %v", lg, err)
	}
	clean := "xfs_logprint:\n    log tail: 35 head: 35 state: <CLEAN>\n"
	if lg, err = parseLogprint([]byte(clean)); err != nil || lg != (LabLog{Tail: "35", Head: "35", State: "CLEAN"}) || !labLogCovered(lg) {
		t.Fatalf("%+v %v", lg, err)
	}
	uncovered := "    log tail: 8 head: 18 state: <DIRTY>\nLOG REC AT LSN cycle 1 block 8 (0x1, 0x8)\n=====\nTRANS: tid:0x384038f1  #items:30\n" +
		"BUF: cnt:2\n\tBUF:  #regs:2   start blkno:0x0\n\tSUPER Block Buffer:\nINO: cnt:3 total:3\n\tINODE: #regs:3   ino:0x80\n\tCORE inode:\n" +
		"BUF: cnt:2\n\tBUF:  #regs:2   start blkno:0x2\n\tAGI Buffer: (XAGI)\nDQ : cnt:2\n\tDQUOT: #regs:2\n"
	if lg, err = parseLogprint([]byte(uncovered)); err != nil || lg != (LabLog{Tail: "8", Head: "18", State: "DIRTY", Transactions: 1, SuperblockItems: 1, OtherItems: 3, FirstOther: "INO:"}) || labLogCovered(lg) {
		t.Fatalf("%+v %v", lg, err)
	}
	for _, bad := range []string{"", "log tail: 35 head: 35\n", "log tail: 35 head: 35 state: <CLEAN>\nlog tail: 1 head: 2 state: <DIRTY>\n", "log tail: x head: 35 state: <CLEAN>\n"} {
		if lg, err := parseLogprint([]byte(bad)); err == nil {
			t.Fatalf("%q parsed as %+v", bad, lg)
		}
	}
}
