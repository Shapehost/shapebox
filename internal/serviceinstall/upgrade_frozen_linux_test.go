package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFrozenUpgradeTasks(t *testing.T) {
	// Treat /dev/zero as the device to exclude. No KVM or live helper is needed.
	var device unix.Stat_t
	journalOK(t, unix.Stat("/dev/zero", &device))
	membership := "0::" + helperMemoryCgroup + "/supervisor\n"
	for _, name := range []string{
		"limits", "repeat", "late device", "leader device", "kvm-vm", "kvm-vcpu", "kvm-vfio", "kvm-arm-vgic-v3", "kvm-arm-vgic-its", "dangling", "not a link",
		"missing fd", "linked fd directory", "bad fd", "negative fd", "bad tid", "zero tid", "missing leader",
		"wrong group", "extra group", "missing group", "unpinned", "canceled", "missing directory",
	} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "task")
			helper := upgradeHelperProcess{pid: 8501, start: 10, digest: hash(nil), executable: upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
			for _, tid := range []string{"8501", "8502"} {
				journalOK(t, os.MkdirAll(filepath.Join(root, tid, "fd"), 0700))
				journalOK(t, os.WriteFile(filepath.Join(root, tid, "cgroup"), []byte(membership), 0600))
			}
			leader := filepath.Join(root, "8501")
			worker := filepath.Join(root, "8502")
			fds := filepath.Join(worker, "fd")
			group := filepath.Join(worker, "cgroup")
			journalOK(t, os.Symlink("/dev/null", filepath.Join(leader, "fd", "0")))
			journalOK(t, os.Symlink("/dev/null", filepath.Join(fds, "0")))
			tasks, err := os.Open(root)
			journalOK(t, err)
			defer tasks.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			scan := func() error { return scanFrozenUpgradeTasks(ctx, tasks, helper, uint64(device.Rdev)) }
			switch name {
			case "limits":
				// Use hard links to model repeated descriptor tables without creating
				// 16,384 distinct inodes. Charge every task, including the leader.
				for i := 1; i < 32; i++ {
					journalOK(t, os.Symlink("/dev/null", filepath.Join(leader, "fd", strconv.Itoa(i))))
				}
				for i := 1; i < 512; i++ {
					dir := filepath.Join(root, strconv.Itoa(helper.pid+i))
					start := 0
					if i == 1 {
						start = 1 // worker already has fd 0
					} else {
						journalOK(t, os.MkdirAll(filepath.Join(dir, "fd"), 0700))
						journalOK(t, os.Link(group, filepath.Join(dir, "cgroup")))
					}
					for j := start; j < 32; j++ {
						fd := strconv.Itoa(j)
						journalOK(t, os.Link(filepath.Join(leader, "fd", fd), filepath.Join(dir, "fd", fd)))
					}
				}
				journalOK(t, scan())
				extra := filepath.Join(fds, "32")
				journalOK(t, os.Symlink("/dev/null", extra))
				if err := scan(); err != ErrRecoveryRequired {
					t.Fatalf("aggregate descriptor limit: %v", err)
				}
				journalOK(t, os.Remove(extra))
				// The 513th task has no descriptors, so only the task bound applies.
				last := filepath.Join(root, strconv.Itoa(helper.pid+512))
				journalOK(t, os.MkdirAll(filepath.Join(last, "fd"), 0700))
				journalOK(t, os.Link(group, filepath.Join(last, "cgroup")))
			case "repeat", "late device":
				// The caller's directory offset cannot substitute for a complete scan.
				_, err := tasks.Readdirnames(-1)
				journalOK(t, err)
				journalOK(t, scan())
				if name == "repeat" {
					journalOK(t, scan())
					return
				}
				// A nonleader can have an independent descriptor table.
				alias := filepath.Join(base, "alias")
				journalOK(t, os.Symlink("/dev/zero", alias))
				journalOK(t, os.Symlink(alias, filepath.Join(fds, "1")))
			case "leader device":
				journalOK(t, os.Symlink("/dev/zero", filepath.Join(leader, "fd", "1")))
			case "kvm-vm", "kvm-vcpu", "kvm-vfio", "kvm-arm-vgic-v3", "kvm-arm-vgic-its":
				target := filepath.Join(base, "anon_inode:["+name+"]")
				journalOK(t, os.WriteFile(target, nil, 0600))
				journalOK(t, os.Symlink(target, filepath.Join(fds, "1")))
			case "dangling":
				journalOK(t, os.Symlink(filepath.Join(base, "missing"), filepath.Join(fds, "1")))
			case "not a link":
				journalOK(t, os.WriteFile(filepath.Join(fds, "1"), nil, 0600))
			case "missing fd":
				journalOK(t, os.RemoveAll(fds))
			case "linked fd directory":
				journalOK(t, os.Rename(fds, filepath.Join(base, "moved")))
				journalOK(t, os.Symlink(filepath.Join(base, "moved"), fds))
			case "bad fd":
				journalOK(t, os.Symlink("/dev/null", filepath.Join(fds, "01")))
			case "negative fd":
				journalOK(t, os.Symlink("/dev/null", filepath.Join(fds, "-1")))
			case "bad tid":
				journalOK(t, os.Rename(worker, filepath.Join(root, "08502")))
			case "zero tid":
				journalOK(t, os.Rename(worker, filepath.Join(root, "0")))
			case "missing leader":
				journalOK(t, os.RemoveAll(leader))
			case "wrong group":
				journalOK(t, os.WriteFile(group, []byte("0::"+helperMemoryCgroup+"\n"), 0600))
			case "extra group":
				journalOK(t, os.WriteFile(group, []byte(membership+membership), 0600))
			case "missing group":
				journalOK(t, os.Remove(group))
			case "unpinned":
				helper.executable.Ino = 0
			case "canceled":
				cancel()
			case "missing directory":
				tasks = nil
			}
			if err := scan(); err != ErrRecoveryRequired {
				t.Fatalf("expected recovery refusal, got %v", err)
			}
		})
	}
}
