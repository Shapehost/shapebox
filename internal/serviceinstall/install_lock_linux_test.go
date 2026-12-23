package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"
)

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
