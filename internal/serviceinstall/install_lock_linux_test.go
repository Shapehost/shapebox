package serviceinstall

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestServiceInstallUpgradeJournal(t *testing.T) {
	for _, name := range []string{"absent", "empty", "populated", "file", "symlink", "dangling"} {
		t.Run(name, func(t *testing.T) {
			data, units := t.TempDir(), t.TempDir()
			journal := filepath.Join(data, "service-upgrade")
			record := filepath.Join(journal, "intent.json")
			const body = "retained evidence"
			want := ErrRecoveryRequired
			paths := []string{data, units}
			switch name {
			case "absent":
				want = nil
			case "empty", "populated":
				want = ErrUpgradedInstallation
				journalOK(t, os.Mkdir(journal, 0700))
				if name == "populated" {
					journalOK(t, os.WriteFile(record, []byte(body), 0600))
					paths = append(paths, record)
				}
			case "file":
				journalOK(t, os.WriteFile(journal, []byte(body), 0600))
			case "symlink":
				journalOK(t, os.Symlink(units, journal))
			case "dangling":
				journalOK(t, os.Symlink("missing", journal))
			}
			if want != nil {
				paths = append(paths, journal)
			}
			// Compare identity and change time without following a link
			// or relying on directory contents alone to reveal a rewrite.
			stat := func(path string) unix.Stat_t {
				t.Helper()
				var st unix.Stat_t
				journalOK(t, unix.Lstat(path, &st))
				return st
			}
			before := make(map[string]unix.Stat_t)
			for _, path := range paths {
				before[path] = stat(path)
			}
			release, err := lockServiceInstallIn(data, units)
			if release != nil {
				release()
			}
			if err != want || (release == nil) != (want != nil) || (err != nil && !errors.Is(err, ErrRecoveryRequired)) {
				t.Fatalf("release=%t, error=%v, want %v", release != nil, err, want)
			}
			for _, path := range []string{data, units} {
				lock, err := lockData(path)
				journalOK(t, err)
				journalOK(t, lock.Close())
			}
			for path, old := range before {
				now := stat(path)
				if now.Dev != old.Dev || now.Ino != old.Ino || now.Ctim != old.Ctim || now.Mode != old.Mode || now.Size != old.Size {
					t.Fatalf("installation check changed %s", path)
				}
			}
			if name == "populated" {
				raw, err := os.ReadFile(record)
				journalOK(t, err)
				if string(raw) != body {
					t.Fatal("installation check changed upgrade evidence")
				}
			}
		})
	}
	t.Run("lookup failure", func(t *testing.T) {
		data, err := os.Open(t.TempDir())
		journalOK(t, err)
		journalOK(t, data.Close())
		if err := requireNoUpgradeJournal(data); err != ErrRecoveryRequired {
			t.Fatalf("closed DATA lookup returned %v", err)
		}
	})
}

func TestServiceInstallSharedUnitDirectory(t *testing.T) {
	root := t.TempDir()
	first, second, units := filepath.Join(root, "first"), filepath.Join(root, "second"), filepath.Join(root, "units")
	for _, path := range []string{first, second, units} {
		journalOK(t, os.Mkdir(path, 0700))
	}
	func() {
		release, err := lockServiceInstallIn(first, units)
		journalOK(t, err)
		defer release()
		if other, err := lockServiceInstallIn(second, units); err == nil {
			other()
			t.Fatal("second installation acquired shared units")
		}
		// Contention must release only the second installation's DATA.
		free, err := lockData(second)
		journalOK(t, err)
		journalOK(t, free.Close())
		for _, path := range []string{first, units} {
			if lock, err := lockData(path); err == nil {
				lock.Close()
				t.Fatalf("first installation lost %s", path)
			}
		}
	}()
	retry, err := lockServiceInstallIn(second, units)
	journalOK(t, err)
	retry()
}
