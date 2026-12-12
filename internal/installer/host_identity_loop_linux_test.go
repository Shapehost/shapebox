//go:build linux

package installer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const (
	loopBootA = "01234567-89ab-cdef-0123-456789abcdef"
	loopBootB = "11111111-89ab-cdef-0123-456789abcdef"
)

// TestDataIdentityOnRealFilesystems mounts loop filesystems to check which
// identity fields survive a new mount of the same filesystem (what a reboot
// does to the data mount) and which tell two filesystems apart. It needs
// root with mount and loop rights (a privileged container or a VM) and
// mkfs.xfs: SHAPEBOX_TEST_LOOP_FILESYSTEMS=1 runs it, otherwise it skips.
// Run it on the oldest supported kernel (Ubuntu 24.04 GA, 6.8).
//
// XFS:
//   - filesystemUUID (XFS_IOC_FSGEOMETRY) equals blkid's UUID;
//   - the same filesystem mounted again, with its old mount ID taken by
//     another mount, keeps UUID, st_dev and data inode: CompareDataIdentity
//     accepts it in a new boot and refuses it (mount) in the same boot;
//   - xfs_admin -U on the same filesystem changes only the UUID: filesystem;
//   - a fresh mkfs attached to the same loop device keeps st_dev and the
//     data inode: only the UUID tells it apart (filesystem);
//   - the same image re-attached on another loop minor (its first loop
//     device held by another image, like a dm or NVMe minor handed out in
//     another order at boot) has another st_dev, and the same UUID and
//     inode: CompareDataIdentity accepts it in a new boot and refuses it
//     (data_device) in the recorded boot (INS-43 S1). The UUID is read
//     with FilesystemUUIDOf on the descriptor that was fstat'd.
//
// ext4, btrfs and tmpfs (when available) answer ENOTTY: an observation
// without a UUID compares as IdentityUnobserved, so preflight blocks and
// teardown refuses. tmpfs content does not survive a reboot anyway.
func TestDataIdentityOnRealFilesystems(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_LOOP_FILESYSTEMS") != "1" || os.Geteuid() != 0 {
		t.Skip("set SHAPEBOX_TEST_LOOP_FILESYSTEMS=1 and run as root with mount rights")
	}
	t.Logf("kernel %s", strings.TrimSpace(run(t, "uname", "-r")))
	if _, err := exec.LookPath("mkfs.xfs"); err != nil {
		t.Fatal("mkfs.xfs not found")
	}
	t.Run("xfs", loopXFS)
	t.Run("xfs-renumbered", loopXFSRenumbered)
	for _, fs := range []string{"ext4", "btrfs"} {
		if _, err := exec.LookPath("mkfs." + fs); err != nil {
			t.Logf("%s: mkfs.%s not found, skipped", fs, fs)
			continue
		}
		t.Run(fs, func(t *testing.T) { loopNoUUID(t, fs) })
	}
	t.Run("tmpfs", func(t *testing.T) {
		dir := t.TempDir()
		run(t, "mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", dir)
		defer run(t, "umount", dir)
		st := stat(t, dir)
		requireUnobserved(t, "tmpfs", dir, st)
	})
}

type observed struct {
	DataIdentity
	FSType string
}

// loopImages creates n sparse images formatted with fs and returns them, a
// mount point and a second directory to hold a mount.
func loopImages(t *testing.T, fs string, n int) (imgs []string, mnt, hold string) {
	t.Helper()
	dir := t.TempDir()
	mnt, hold = filepath.Join(dir, "mnt"), filepath.Join(dir, "hold")
	for _, d := range []string{mnt, hold} {
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < n; i++ {
		img := filepath.Join(dir, strconv.Itoa(i)+".img")
		if err := os.WriteFile(img, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(img, 512<<20); err != nil {
			t.Fatal(err)
		}
		run(t, "mkfs."+fs, "-q", img)
		imgs = append(imgs, img)
	}
	return imgs, mnt, hold
}

func attach(t *testing.T, img string) string {
	t.Helper()
	loop := strings.TrimSpace(run(t, "losetup", "--find", "--show", img))
	ensureLoopNode(t, loop)
	return loop
}

func loopXFS(t *testing.T) {
	imgs, mnt, hold := loopImages(t, "xfs", 2)
	loop := attach(t, imgs[0])
	t.Cleanup(func() {
		exec.Command("umount", hold).Run()
		exec.Command("umount", mnt).Run()
		exec.Command("losetup", "-d", loop).Run()
	})
	first := mountAndObserve(t, loop, mnt, true)
	if want := strings.TrimSpace(run(t, "blkid", "-p", "-s", "UUID", "-o", "value", loop)); first.FilesystemUUID != want || first.FSType != "xfs" {
		t.Fatalf("UUID %s (%s), blkid %s", first.FilesystemUUID, first.FSType, want)
	}
	run(t, "umount", mnt)
	// Take the freed mount ID so the next mount gets another one.
	run(t, "mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", hold)
	again := mountAndObserve(t, loop, mnt, false)
	t.Logf("xfs: first %+v, again %+v", first, again)
	if again.FilesystemUUID != first.FilesystemUUID || again.DataDevice != first.DataDevice || again.DataInode != first.DataInode {
		t.Fatalf("same filesystem changed identity: %+v vs %+v", first, again)
	}
	if again.MountID == first.MountID {
		t.Fatal("the remount kept its mount ID; the test did not model a reboot")
	}
	recorded := withHost(first.DataIdentity, loopBootA)
	if d := CompareDataIdentity(recorded, withHost(again.DataIdentity, loopBootB)); d != "" {
		t.Fatalf("same filesystem in a new boot refused: %s", d)
	}
	if d := CompareDataIdentity(recorded, withHost(again.DataIdentity, loopBootA)); d != IdentityMount {
		t.Fatalf("new mount in the same boot: got %q, want mount", d)
	}
	run(t, "umount", mnt)

	// A new UUID on the same filesystem.
	run(t, "xfs_admin", "-U", "generate", loop)
	relabeled := mountAndObserve(t, loop, mnt, false)
	t.Logf("xfs: after xfs_admin -U %+v", relabeled)
	if want := strings.TrimSpace(run(t, "blkid", "-p", "-s", "UUID", "-o", "value", loop)); relabeled.FilesystemUUID != want || relabeled.FilesystemUUID == first.FilesystemUUID {
		t.Fatalf("after xfs_admin -U: UUID %s, blkid %s, before %s", relabeled.FilesystemUUID, want, first.FilesystemUUID)
	}
	if d := CompareDataIdentity(recorded, withHost(relabeled.DataIdentity, loopBootB)); d != IdentityFilesystem {
		t.Fatalf("relabeled filesystem: got %q, want filesystem", d)
	}
	run(t, "umount", mnt)

	// Another filesystem on the same loop device.
	run(t, "losetup", "-d", loop)
	run(t, "losetup", loop, imgs[1])
	other := mountAndObserve(t, loop, mnt, true)
	t.Logf("xfs: other filesystem %+v", other)
	if other.FilesystemUUID == first.FilesystemUUID {
		t.Fatal("two mkfs runs gave one UUID")
	}
	if other.DataDevice != first.DataDevice || other.DataInode != first.DataInode {
		t.Logf("xfs: device/inode differ too (%d/%d vs %d/%d)", other.DataDevice, other.DataInode, first.DataDevice, first.DataInode)
	}
	if d := CompareDataIdentity(recorded, withHost(other.DataIdentity, loopBootB)); d != IdentityFilesystem {
		t.Fatalf("other filesystem: got %q, want filesystem", d)
	}
}

// loopXFSRenumbered re-attaches one XFS image on another loop minor: the
// device number changes, the filesystem does not.
func loopXFSRenumbered(t *testing.T) {
	imgs, mnt, _ := loopImages(t, "xfs", 1)
	dummy := filepath.Join(t.TempDir(), "dummy.img")
	if err := os.WriteFile(dummy, make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	loops := []string{}
	t.Cleanup(func() {
		exec.Command("umount", mnt).Run()
		for _, l := range loops {
			exec.Command("losetup", "-d", l).Run()
		}
	})
	first := attach(t, imgs[0])
	loops = append(loops, first)
	before := mountAndObserve(t, first, mnt, true)
	run(t, "umount", mnt)
	run(t, "losetup", "-d", first)
	// Hold the first minor with another image, so the same image comes
	// back on another one.
	run(t, "losetup", first, dummy)
	second := attach(t, imgs[0])
	loops = append(loops, second)
	if second == first {
		t.Fatalf("the image came back on %s; the test did not renumber it", first)
	}
	after := mountAndObserve(t, second, mnt, false)
	t.Logf("xfs: on %s %+v, on %s %+v", first, before, second, after)
	if after.DataDevice == before.DataDevice {
		t.Fatalf("st_dev %d did not change with the loop minor", after.DataDevice)
	}
	if after.FilesystemUUID != before.FilesystemUUID || after.DataInode != before.DataInode {
		t.Fatalf("the re-attached filesystem changed identity: %+v vs %+v", before, after)
	}
	// The UUID of the descriptor that was fstat'd for the identity.
	f, err := os.Open(filepath.Join(mnt, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var st syscall.Stat_t
	if err = syscall.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	uuid, err := FilesystemUUIDOf(int(f.Fd()))
	if err != nil || uuid != before.FilesystemUUID || uint64(st.Dev) != after.DataDevice || st.Ino != before.DataInode {
		t.Fatalf("descriptor: uuid %q (%v), dev %d inode %d", uuid, err, st.Dev, st.Ino)
	}
	recorded := withHost(before.DataIdentity, loopBootA)
	if d := CompareDataIdentity(recorded, withHost(after.DataIdentity, loopBootB)); d != "" {
		t.Fatalf("renumbered filesystem in a new boot refused: %s", d)
	}
	if d := CompareDataIdentity(recorded, withHost(after.DataIdentity, loopBootA)); d != IdentityDevice {
		t.Fatalf("renumbered device in the recorded boot: got %q, want data_device", d)
	}
	legacy := recorded
	legacy.BootID, legacy.FilesystemUUID, legacy.MountID = "", "", after.MountID
	if d := CompareDataIdentity(legacy, withHost(after.DataIdentity, loopBootB)); d != IdentityDevice {
		t.Fatalf("record without a UUID, renumbered: got %q, want data_device", d)
	}
}

// loopNoUUID: a filesystem other than XFS has no UUID through
// XFS_IOC_FSGEOMETRY, so its observation is incomplete.
func loopNoUUID(t *testing.T, fs string) {
	imgs, mnt, _ := loopImages(t, fs, 1)
	loop := attach(t, imgs[0])
	t.Cleanup(func() { exec.Command("umount", mnt).Run(); exec.Command("losetup", "-d", loop).Run() })
	run(t, "mount", loop, mnt)
	requireUnobserved(t, fs, mnt, stat(t, mnt))
}

func requireUnobserved(t *testing.T, fs, dir string, st syscall.Stat_t) {
	t.Helper()
	uuid, err := filesystemUUID(dir, uint64(st.Dev), st.Ino)
	t.Logf("%s: dev %d inode %d uuid %q err %v", fs, st.Dev, st.Ino, uuid, err)
	if err == nil {
		t.Fatalf("%s gave a UUID through the XFS ioctl", fs)
	}
	now := withHost(DataIdentity{MountID: "1", DataDevice: uint64(st.Dev), DataInode: st.Ino}, loopBootB)
	if d := CompareDataIdentity(now, now); d != IdentityUnobserved {
		t.Fatalf("%s observation without a UUID: got %q, want unobserved", fs, d)
	}
}

func withHost(d DataIdentity, boot string) DataIdentity {
	d.MachineIDHash, d.BootID = strings.Repeat("a", 64), boot
	return d
}

func mountAndObserve(t *testing.T, loop, mnt string, create bool) observed {
	t.Helper()
	run(t, "mount", loop, mnt)
	data := filepath.Join(mnt, "data")
	if create {
		if err := os.Mkdir(data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	st := stat(t, data)
	uuid, err := filesystemUUID(data, uint64(st.Dev), st.Ino)
	if err != nil {
		t.Fatal("XFS_IOC_FSGEOMETRY:", err)
	}
	info, err := boundedRead("/proc/self/mountinfo", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	id, fsType, err := parseMount(info, data)
	if err != nil {
		t.Fatal(err)
	}
	return observed{DataIdentity{FilesystemUUID: uuid, MountID: id, DataDevice: uint64(st.Dev), DataInode: st.Ino}, fsType}
}

func stat(t *testing.T, p string) syscall.Stat_t {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// ensureLoopNode creates /dev/loopN in a container whose /dev predates it.
func ensureLoopNode(t *testing.T, loop string) {
	t.Helper()
	if _, err := os.Stat(loop); err == nil {
		return
	}
	n, err := strconv.Atoi(strings.TrimPrefix(loop, "/dev/loop"))
	if err != nil {
		t.Fatal(loop, err)
	}
	if err = syscall.Mknod(loop, syscall.S_IFBLK|0660, 7<<8|n); err != nil {
		t.Fatal(err)
	}
}
