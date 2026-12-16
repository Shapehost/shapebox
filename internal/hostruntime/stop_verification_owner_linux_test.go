package hostruntime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStopVerificationOwner(t *testing.T) {
	requireRoot(t, "retained runtime disk ownership")
	for _, tc := range []string{
		"exact", "session", "workspace", "work", "jail", "symlink_parent", "jail_fd",
		"workspace_mode", "work_mode", "jail_mode", "jail_group", "root", "data", "symlink",
		"alias", "fifo", "truncated", "disk_mode", "disk_group", "disk_uid", "profile",
		"prepared", "data_changed", "swapped",
	} {
		t.Run(tc, func(t *testing.T) {
			m, s, _ := stopVerificationFixture(t)
			m.mu.Lock()
			defer m.mu.Unlock()
			base, o := ownershipFixture(t)
			ws := filepath.Join(base, "ws")
			s.work = filepath.Join(ws, "persistent-disks", s.id)
			s.jail = filepath.Join(s.work, "jails", "firecracker", s.id, "root")
			check := func(err error) { t.Helper(); ownershipMust(t, err) }
			check(os.MkdirAll(s.jail, 0700))
			lock, err := persistentLock(ws)
			check(err)
			defer lock.Close()
			m.lock = lock
			s.p = Profile{Workspace: ws, UID: o.RuntimeUID, GID: o.RuntimeGID}
			m.p = s.p
			o.ProfileSHA256 = profileHash(m.p)
			o.RuntimeProfileSHA256 = m.p.RuntimeShape().SHA256()
			m.active.ProfileSHA256 = o.ProfileSHA256
			o.Work, err = ownershipDirectory(s.work, 0, uint32(os.Getegid()))
			check(err)
			jail, err := os.Open(s.jail)
			check(err)
			defer jail.Close()
			s.jailfd = int(jail.Fd())
			o.Jail, _, err = ownershipObjectFD(s.jailfd)
			check(err)
			root, data := filepath.Join(s.jail, "root.ext4"), filepath.Join(s.jail, "data.ext4")
			create := func(path string) *os.File {
				f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
				check(err)
				t.Cleanup(func() { f.Close() })
				check(f.Truncate(1024))
				check(f.Chown(int(o.RuntimeUID), int(o.RuntimeGID)))
				return f
			}
			rf, df := create(root), create(data)
			// Make the write case independent of filesystem timestamp resolution.
			check(os.Chtimes(data, time.Unix(1, 0), time.Unix(1, 0)))
			o.RootDisk, _, err = ownershipObjectFD(int(rf.Fd()))
			check(err)
			o.DataDisk, _, err = ownershipObjectFD(int(df.Fd()))
			check(err)
			s.ownership = o
			stop := strings.Repeat("d", 32)
			proof, err := (&authorizedShutdownFake{}).Shutdown(t.Context(), ShutdownEvidence{Version: 1, StartOperationID: s.id, StartCommandSHA256: m.active.CommandSHA256, GuestBootID: m.active.GuestBootID, StopOperationID: stop}, func(string, ShutdownEvidence) error { return nil })
			check(err)
			_, err = s.challengeStopVerificationLocked(m, "node", strings.Repeat("f", 64), stop, proof, ErrPersistentSourceTimeout)
			check(err)
			a := s.verification
			pin, err := a.pinOwnerLocked()
			check(err)
			defer func() {
				if a.spent || !m.unfinishedShutdown || s.stopped {
					t.Error("ownership comparison altered lifecycle")
				}
			}()
			switch tc {
			case "exact":
				check(pin.recheckLocked())
				check(pin.recheckLocked())
				return
			case "session":
				other := *s
				m.session = &other
			case "workspace":
				check(os.Rename(ws, ws+".old"))
				check(os.Mkdir(ws, 0700))
			case "work":
				check(os.Rename(s.work, s.work+".old"))
				check(os.Mkdir(s.work, 0700))
				check(os.Rename(s.work+".old/jails", s.work+"/jails"))
			case "jail":
				check(os.Rename(s.jail, s.jail+".old"))
				check(os.Mkdir(s.jail, 0700))
				for _, name := range []string{"root.ext4", "data.ext4"} {
					check(os.Rename(s.jail+".old/"+name, s.jail+"/"+name))
				}
			case "symlink_parent":
				path := s.work + "/jails"
				check(os.Rename(path, path+".old"))
				check(os.Symlink("jails.old", path))
			case "jail_fd":
				s.jailfd = int(lock.Fd())
			case "workspace_mode":
				check(os.Chmod(ws, 0755))
			case "work_mode":
				check(os.Chmod(s.work, 0755))
			case "jail_mode":
				check(os.Chmod(s.jail, 0770))
			case "jail_group":
				check(os.Chown(s.jail, 0, 1234))
			case "root", "data":
				path := root
				if tc == "data" {
					path = data
				}
				check(os.Rename(path, path+".old"))
				create(path)
			case "symlink":
				check(os.Rename(data, data+".old"))
				check(os.Symlink("data.ext4.old", data))
			case "alias":
				check(os.Link(root, root+".alias"))
			case "fifo":
				check(os.Remove(data))
				check(unix.Mkfifo(data, 0600))
			case "truncated":
				check(rf.Truncate(1023))
			case "disk_mode":
				check(df.Chmod(0644))
			case "disk_group":
				check(rf.Chown(-1, 1234))
			case "disk_uid":
				check(df.Chown(1234, -1))
			case "profile":
				s.p.GID++
			case "swapped":
				check(os.Rename(root, root+".old"))
				check(os.Rename(data, root))
				check(os.Rename(root+".old", data))
			case "prepared":
				s.ownership.Helper.StartTicks++
			case "data_changed":
				_, err = df.WriteAt([]byte("X"), 0)
				check(err)
			}
			if err := pin.recheckLocked(); err != ErrRecoveryRequired {
				t.Fatal("retained changed observation", err)
			}
			if tc != "prepared" && tc != "data_changed" {
				if got, err := a.pinOwnerLocked(); err != ErrRecoveryRequired || got != nil {
					t.Fatal("accepted invalid first observation", err)
				}
			}
		})
	}
}
