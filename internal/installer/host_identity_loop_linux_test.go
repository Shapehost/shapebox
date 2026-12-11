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

// TestDataIdentityOnRealFilesystems mounts loop filesystems to check which
// identity fields survive a new mount of the same filesystem (what a reboot
// does to the data mount) and which tell two filesystems apart. It needs
// root with mount and loop rights (a privileged container) and mkfs tools:
// SHAPEBOX_TEST_LOOP_FILESYSTEMS=1 runs it, otherwise it skips.
//
// For each of xfs, ext4 and btrfs (when its mkfs exists):
//   - the same filesystem mounted again, with its old mount ID taken by
//     another mount, keeps its UUID (equal to blkid's) and data inode;
//     on xfs and ext4 also its st_dev, so CompareDataIdentity across boots
//     accepts it while the mount ID differs;
//   - a fresh filesystem of the same type attached to the same loop device
//     has the same st_dev and data inode, and only the UUID differs:
//     CompareDataIdentity reports IdentityFilesystem.
//
// A filesystem whose FS_IOC_GETFSUUID fails (btrfs answered ENOTTY on Linux
// 7.0) must compare as IdentityUnobserved: preflight blocks it and teardown
// refuses. tmpfs is only logged: its content does not survive a reboot (it
// gets a new random UUID per mount).
func TestDataIdentityOnRealFilesystems(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_LOOP_FILESYSTEMS") != "1" || os.Geteuid() != 0 {
		t.Skip("set SHAPEBOX_TEST_LOOP_FILESYSTEMS=1 and run as root in a privileged container")
	}
	ran := 0
	for _, fs := range []string{"xfs", "ext4", "btrfs"} {
		if _, err := exec.LookPath("mkfs." + fs); err != nil {
			t.Logf("%s: mkfs.%s not found, skipped", fs, fs)
			continue
		}
		ran++
		t.Run(fs, func(t *testing.T) { loopFilesystem(t, fs) })
	}
	if ran == 0 {
		t.Fatal("no mkfs tool found")
	}
	t.Run("tmpfs", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 2; i++ {
			run(t, "mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", dir)
			st := stat(t, dir)
			uuid, err := filesystemUUID(dir, uint64(st.Dev), st.Ino)
			t.Logf("tmpfs mount %d: dev %d inode %d uuid %q err %v", i, st.Dev, st.Ino, uuid, err)
			run(t, "umount", dir)
		}
	})
}

type observed struct {
	DataIdentity
	FSType string
}

func loopFilesystem(t *testing.T, fs string) {
	dir := t.TempDir()
	imgA, imgB, mnt, hold := filepath.Join(dir, "a.img"), filepath.Join(dir, "b.img"), filepath.Join(dir, "mnt"), filepath.Join(dir, "hold")
	for _, d := range []string{mnt, hold} {
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, img := range []string{imgA, imgB} {
		if err := os.WriteFile(img, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(img, 512<<20); err != nil {
			t.Fatal(err)
		}
		run(t, "mkfs."+fs, "-q", img)
	}
	loop := strings.TrimSpace(run(t, "losetup", "--find", "--show", imgA))
	ensureLoopNode(t, loop)
	t.Cleanup(func() {
		exec.Command("umount", hold).Run()
		exec.Command("umount", mnt).Run()
		exec.Command("losetup", "-d", loop).Run()
	})

	first, err := mountAndObserve(t, loop, mnt, true)
	if err != nil {
		t.Logf("%s: FS_IOC_GETFSUUID: %v", fs, err)
		if xfsOrExt4(fs) {
			t.Fatal("no UUID on", fs)
		}
		now := first.DataIdentity
		now.MachineIDHash, now.BootID = strings.Repeat("a", 64), "11111111-89ab-cdef-0123-456789abcdef"
		if d := CompareDataIdentity(now, now); d != IdentityUnobserved {
			t.Fatalf("observation without a UUID: got %q, want unobserved", d)
		}
		return
	}
	if want := strings.TrimSpace(run(t, "blkid", "-p", "-s", "UUID", "-o", "value", loop)); xfsOrExt4(fs) && first.FilesystemUUID != want {
		t.Fatalf("UUID %s, blkid %s", first.FilesystemUUID, want)
	}
	run(t, "umount", mnt)
	// Take the freed mount ID so the next mount gets another one.
	run(t, "mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", hold)
	again, err := mountAndObserve(t, loop, mnt, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: first %+v, again %+v", fs, first, again)
	if again.FilesystemUUID != first.FilesystemUUID || again.DataInode != first.DataInode || again.FSType != fs {
		t.Fatalf("same filesystem changed identity: %+v vs %+v", first, again)
	}
	if again.MountID == first.MountID {
		t.Fatal("the remount kept its mount ID; the test did not model a reboot")
	}
	recorded, now := first.DataIdentity, again.DataIdentity
	recorded.MachineIDHash, now.MachineIDHash = strings.Repeat("a", 64), strings.Repeat("a", 64)
	recorded.BootID, now.BootID = "01234567-89ab-cdef-0123-456789abcdef", "11111111-89ab-cdef-0123-456789abcdef"
	switch {
	case again.DataDevice == first.DataDevice:
		if d := CompareDataIdentity(recorded, now); d != "" {
			t.Fatalf("same filesystem in a new boot refused: %s", d)
		}
		now.BootID = recorded.BootID
		if d := CompareDataIdentity(recorded, now); d != IdentityMount {
			t.Fatalf("new mount in the same boot: got %q, want mount", d)
		}
	case xfsOrExt4(fs):
		t.Fatalf("%s st_dev changed on the same block device: %d -> %d", fs, first.DataDevice, again.DataDevice)
	default:
		// btrfs reports an anonymous st_dev per mount.
		t.Logf("%s: st_dev changed across mounts (%d -> %d): refused as data_device", fs, first.DataDevice, again.DataDevice)
	}
	run(t, "umount", mnt)

	// Another filesystem on the same loop device.
	run(t, "losetup", "-d", loop)
	run(t, "losetup", loop, imgB)
	other, err := mountAndObserve(t, loop, mnt, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: other filesystem %+v", fs, other)
	if other.FilesystemUUID == first.FilesystemUUID {
		t.Fatal("two mkfs runs gave one UUID")
	}
	now = other.DataIdentity
	now.MachineIDHash, now.BootID = recorded.MachineIDHash, "11111111-89ab-cdef-0123-456789abcdef"
	if d := CompareDataIdentity(recorded, now); d != IdentityFilesystem {
		t.Fatalf("other filesystem: got %q, want filesystem", d)
	}
	if xfsOrExt4(fs) && (other.DataDevice != first.DataDevice || other.DataInode != first.DataInode) {
		t.Logf("%s: device/inode differ too (%d/%d vs %d/%d)", fs, other.DataDevice, other.DataInode, first.DataDevice, first.DataInode)
	}
}

func xfsOrExt4(fs string) bool { return fs == "xfs" || fs == "ext4" }

// mountAndObserve mounts loop at mnt and observes mnt/data; the error is
// the UUID read's, with the other fields filled.
func mountAndObserve(t *testing.T, loop, mnt string, create bool) (observed, error) {
	t.Helper()
	run(t, "mount", loop, mnt)
	data := filepath.Join(mnt, "data")
	if create {
		if err := os.Mkdir(data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	st := stat(t, data)
	uuid, uuidErr := filesystemUUID(data, uint64(st.Dev), st.Ino)
	info, err := boundedRead("/proc/self/mountinfo", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	id, fsType, err := parseMount(info, data)
	if err != nil {
		t.Fatal(err)
	}
	return observed{DataIdentity{FilesystemUUID: uuid, MountID: id, DataDevice: uint64(st.Dev), DataInode: st.Ino}, fsType}, uuidErr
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
