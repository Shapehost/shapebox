package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRollbackConfigLock(t *testing.T) {
	for _, name := range []string{"stable", "competing", "unlock", "downgrade", "replacement", "content change", "closed pin", "wrong mode"} {
		t.Run(name, func(t *testing.T) {
			root := rootFixture(t)
			path := filepath.Join(root, "config")
			journalOK(t, os.Mkdir(path, 0700))
			pin, err := os.Open(path)
			journalOK(t, err)
			defer pin.Close()
			if name == "wrong mode" {
				journalOK(t, os.Chmod(path, 0755))
				if _, err := lockRollbackConfig(pin, path); err != ErrRecoveryRequired {
					t.Fatal("nonprivate config accepted", err)
				}
				journalOK(t, os.Chmod(path, 0700))
			}
			if name == "competing" {
				other, err := lockData(path)
				journalOK(t, err)
				if _, err := lockRollbackConfig(pin, path); err != ErrRecoveryRequired {
					t.Fatal("competing lock accepted", err)
				}
				journalOK(t, other.Close())
			}
			lock, err := lockRollbackConfig(pin, path)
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
				journalOK(t, os.Mkdir(path, 0700))
			case "content change":
				journalOK(t, os.Mkdir(filepath.Join(path, "unexpected"), 0700))
			case "closed pin":
				journalOK(t, pin.Close())
			}
			want := name == "stable" || name == "competing" || name == "wrong mode"
			if lock.intact() != want {
				t.Fatal("unexpected configuration lock state")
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
