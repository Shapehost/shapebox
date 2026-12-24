package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRollbackConfigLock(t *testing.T) {
	for _, units := range []bool{false, true} {
		mode, wrong, kind := os.FileMode(0700), os.FileMode(0755), "config"
		if units {
			mode, wrong, kind = 0755, 0775, "units"
		}
		for _, name := range []string{"stable", "competing", "unlock", "downgrade", "replacement", "content change", "closed pin", "wrong mode"} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				root := rootFixture(t)
				path := filepath.Join(root, kind)
				journalOK(t, os.Mkdir(path, mode))
				pin, err := os.Open(path)
				journalOK(t, err)
				defer pin.Close()
				if name == "wrong mode" {
					journalOK(t, os.Chmod(path, wrong))
					if _, err := lockRollbackDirectory(pin, path, units); err != ErrRecoveryRequired {
						t.Fatal("unsafe mode accepted", err)
					}
					journalOK(t, os.Chmod(path, mode))
				}
				if name == "competing" {
					other, err := lockData(path)
					journalOK(t, err)
					if _, err := lockRollbackDirectory(pin, path, units); err != ErrRecoveryRequired {
						t.Fatal("competing lock accepted", err)
					}
					journalOK(t, other.Close())
				}
				lock, err := lockRollbackDirectory(pin, path, units)
				journalOK(t, err)
				defer lock.held.Close()
				if !lock.intact() {
					t.Fatal("initial lock missing")
				}
				if other, err := lockData(path); err == nil {
					other.Close()
					t.Fatal("concurrent lock acquired")
				}
				switch name {
				case "unlock":
					journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_UN))
				case "downgrade":
					journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_SH|unix.LOCK_NB))
				case "replacement":
					journalOK(t, os.Rename(path, path+".old"))
					journalOK(t, os.Mkdir(path, mode))
				case "content change":
					journalOK(t, os.Mkdir(filepath.Join(path, "unexpected"), 0700))
					// Some filesystems give both directories the same tick
					// and leave the parent's size unchanged. Model an earlier
					// observation if the two stamps would otherwise coincide.
					stamp, err := lockedUpgradeDirectoryStamp(lock.held, units)
					journalOK(t, err)
					if stamp == lock.stamp {
						lock.stamp.Changed.Nsec ^= 1
					}
				case "closed pin":
					journalOK(t, pin.Close())
				}
				want := name == "stable" || name == "competing" || name == "wrong mode"
				if lock.intact() != want {
					t.Fatal("unexpected directory lock state")
				}
				journalOK(t, lock.held.Close())
				if lock.intact() {
					t.Fatal("closed lock accepted")
				}
				if want && !rollbackRootMatches(pin, path) {
					t.Fatal("caller lost its pin")
				}
				again, err := lockData(path)
				journalOK(t, err)
				journalOK(t, again.Close())
			})
		}
	}
}
