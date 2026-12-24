package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeServiceRoots(t *testing.T) {
	for _, name := range []string{
		"stable", "unlocked DATA", "different DATA open", "shared DATA", "busy units", "busy config",
		"replace units", "replace config", "drop DATA lock",
		"first journal", "later publication", "config changed", "reacquired DATA",
	} {
		t.Run(name, func(t *testing.T) {
			root := rootFixture(t)
			pin := func(base string, mode os.FileMode) *os.File {
				t.Helper()
				path := filepath.Join(root, base)
				journalOK(t, os.Mkdir(path, mode))
				journalOK(t, os.Chmod(path, mode))
				f, err := os.Open(path)
				journalOK(t, err)
				t.Cleanup(func() { journalOK(t, f.Close()) })
				return f
			}
			data, units, config := pin("DATA", 0700), pin("units", 0755), pin("config", 0700)
			dataLock := unix.LOCK_EX
			switch name {
			case "unlocked DATA", "different DATA open":
				dataLock = 0
			case "shared DATA":
				dataLock = unix.LOCK_SH
			}
			if dataLock != 0 {
				journalOK(t, unix.Flock(int(data.Fd()), dataLock|unix.LOCK_NB))
			}
			var competitor *os.File
			switch name {
			case "different DATA open", "busy units", "busy config":
				target := units
				if name == "different DATA open" {
					target = data
				} else if name == "busy config" {
					target = config
				}
				var err error
				competitor, err = lockData(target.Name())
				journalOK(t, err)
				defer func() {
					if competitor != nil {
						competitor.Close()
					}
				}()
				// A lock on another open of the same inode does not
				// establish ownership through the caller's descriptor.
				caller, err := target.Stat()
				journalOK(t, err)
				other, err := competitor.Stat()
				journalOK(t, err)
				if !os.SameFile(caller, other) {
					t.Fatal("competing lock on different inode")
				}
			}
			// A second independent open must not even obtain a shared lock.
			requireExclusive := func(file *os.File) {
				t.Helper()
				probe, err := os.Open(file.Name())
				journalOK(t, err)
				defer probe.Close()
				if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatalf("expected exclusive lock on %s, got %v", file.Name(), err)
				}
			}
			locks, err := lockUpgradeServiceRoots(data, units, config, units.Name(), config.Name())
			if dataLock != unix.LOCK_EX || competitor != nil {
				if err != ErrRecoveryRequired || locks != nil {
					t.Fatal("accepted unavailable service roots", err)
				}
				if competitor != nil {
					requireExclusive(competitor)
					journalOK(t, competitor.Close())
					competitor = nil
				}
			} else {
				journalOK(t, err)
				if locks == nil || !locks.intact() {
					t.Fatal("missing initial service locks")
				}
				requireExclusive(data)
				requireExclusive(units)
				requireExclusive(config)
				switch name {
				case "first journal", "later publication":
					journalOK(t, os.Mkdir(filepath.Join(data.Name(), "service-upgrade"), 0700))
					// A directory can retain its size and ctime within one clock
					// tick. Model a distinct prior timestamp in that case.
					stamp, err := lockedUpgradeDataStamp(data)
					journalOK(t, err)
					if stamp == locks.stamp {
						locks.stamp.Changed.Nsec ^= 1
					}
					first := name == "first journal"
					if locks.afterPublish(first) != first || locks.intact() != first {
						t.Fatal("unexpected publication stamp result")
					}
					if first && locks.afterPublish(true) {
						t.Fatal("accepted repeated publication")
					}
				case "config changed":
					journalOK(t, os.Chmod(config.Name(), 0755))
					if locks.afterPublish(true) {
						t.Fatal("publication concealed configuration change")
					}
				case "reacquired DATA":
					journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					if locks.intact() {
						t.Fatal("missed loss of DATA")
					}
					journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
					if locks.afterPublish(true) {
						t.Fatal("reacquisition restored ownership")
					}
				case "replace units", "replace config":
					dir, mode := units, os.FileMode(0755)
					if name == "replace config" {
						dir, mode = config, 0700
					}
					journalOK(t, os.Rename(dir.Name(), dir.Name()+".old"))
					journalOK(t, os.Mkdir(dir.Name(), mode))
					journalOK(t, os.Chmod(dir.Name(), mode))
				case "drop DATA lock":
					journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					dataLock = 0
				}
				if locks.intact() != (name == "stable") {
					t.Error("unexpected service lock lifetime")
				}
				locks.close()
			}
			// Use the original pins even after rename. Failure to acquire
			// config must also have released the earlier units lock.
			for _, file := range []*os.File{units, config} {
				path := file.Name()
				if (file == units && name == "replace units") || (file == config && name == "replace config") {
					path += ".old"
				}
				info, err := file.Stat()
				journalOK(t, err)
				named, err := os.Stat(path)
				journalOK(t, err)
				if !os.SameFile(info, named) {
					t.Fatal("caller pin changed", path)
				}
				again, err := lockData(path)
				journalOK(t, err)
				journalOK(t, again.Close())
			}
			_, err = data.Stat()
			journalOK(t, err)
			if dataLock == unix.LOCK_EX {
				requireExclusive(data)
			} else {
				probe, err := os.Open(data.Name())
				journalOK(t, err)
				defer probe.Close()
				journalOK(t, unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB))
				err = unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB)
				if (dataLock == 0 && err != nil) || (dataLock == unix.LOCK_SH && err != unix.EWOULDBLOCK) {
					t.Fatal("caller DATA lock changed", err)
				}
			}
		})
	}
}
