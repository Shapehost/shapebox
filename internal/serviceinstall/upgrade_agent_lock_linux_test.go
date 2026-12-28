package serviceinstall

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeAgentLock(t *testing.T) {
	for _, name := range []string{
		"stable", "missing", "busy", "shared", "mode", "owner", "group", "hardlink", "symlink", "fifo",
		"nonempty", "state_mode", "state_owner", "lock_lost", "downgraded", "replaced", "mode_drift", "other_state", "closed_state",
	} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			dir := j.data.Name() + "/service-agent"
			path := dir + "/lock"
			open := func(path string) *os.File {
				f, err := os.Open(path)
				journalOK(t, err)
				t.Cleanup(func() { f.Close() })
				return f
			}
			create := func(path string) {
				journalOK(t, os.WriteFile(path, nil, 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			state := open(dir)
			switch name {
			case "missing":
			case "symlink":
				create(dir + "/other")
				journalOK(t, os.Symlink("other", path))
			case "fifo":
				journalOK(t, unix.Mkfifo(path, 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			default:
				create(path)
			}
			valid := false
			switch name {
			case "busy", "shared":
				kind := unix.LOCK_EX
				if name == "shared" {
					kind = unix.LOCK_SH
				}
				other := open(path)
				journalOK(t, unix.Flock(int(other.Fd()), kind|unix.LOCK_NB))
			case "mode":
				journalOK(t, os.Chmod(path, 0640))
			case "owner":
				journalOK(t, os.Chown(path, 0, -1))
			case "group":
				journalOK(t, os.Chown(path, -1, 0))
			case "hardlink":
				journalOK(t, os.Link(path, dir+"/alias"))
			case "nonempty":
				journalOK(t, os.WriteFile(path, []byte("unexpected"), 0600))
			case "state_mode":
				journalOK(t, os.Chmod(dir, 0750))
			case "state_owner":
				journalOK(t, os.Chown(dir, 0, -1))
			case "stable", "lock_lost", "downgraded", "replaced", "mode_drift", "other_state", "closed_state":
				valid = true
			}
			lock, err := pinUpgradeAgentLock(state)
			if !valid {
				if lock != nil || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("unsafe or busy lock accepted", err)
				}
				if name == "missing" {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("missing lock created")
					}
				}
				return
			}
			journalOK(t, err)
			defer func() {
				if lock.held != nil {
					lock.close()
				}
			}()
			fresh := open(dir)
			if !lock.matches(fresh) {
				t.Fatal("fresh descriptor rejected")
			}
			other, err := os.OpenFile(path, os.O_RDWR, 0)
			journalOK(t, err)
			defer other.Close()
			if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Fatal("competing agent was not excluded", err)
			}
			switch name {
			case "stable":
				journalOK(t, lock.close())
				if lock.matches(state) {
					t.Fatal("closed lock still accepted")
				}
				journalOK(t, unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
				_, err := state.Stat()
				journalOK(t, err)
				return
			case "lock_lost":
				journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_UN))
				journalOK(t, unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			case "downgraded":
				journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_SH|unix.LOCK_NB))
			case "replaced":
				create(dir + "/new")
				journalOK(t, os.Rename(dir+"/new", path))
			case "mode_drift":
				journalOK(t, os.Chmod(path, 0644))
			case "other_state":
				otherDir := j.data.Name() + "/other"
				journalOK(t, os.Mkdir(otherDir, 0700))
				journalOK(t, os.Chown(otherDir, int(UID), int(GID)))
				create(otherDir + "/lock")
				fresh = open(otherDir)
			case "closed_state":
				journalOK(t, fresh.Close())
			}
			if lock.matches(fresh) || lock.matches(state) {
				t.Fatal("unsafe observation or reuse after refusal")
			}
		})
	}
}
