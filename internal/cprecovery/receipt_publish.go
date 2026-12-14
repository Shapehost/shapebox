package cprecovery

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// publishReceipt commits at unlink of the staging name. openProtected
// requires one link, including on earlier releases. Until unlink, the
// configured path is either absent or linked twice. Never defer removal:
// on a failed directory sync the extra link must survive a restart.
func publishReceipt(path string, r Receipt, write func(string, any) error, barrier func(string) error, unlink func(string) error) (cleanupSyncUnconfirmed bool, err error) {
	if err := guardOutputParent(path); err != nil {
		return false, err
	}
	dir := filepath.Dir(path)
	staged := filepath.Join(dir, ".restore-pending-"+rand.Text())
	// createPrivateJSON creates exclusively, syncs and closes the file,
	// then syncs the directory before any final name can appear.
	if err := write(staged, r); err != nil {
		return false, err
	}
	f, identity, err := openProtected(staged)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := os.Link(staged, path); err != nil {
		return false, err
	}
	if err := barrier(dir); err != nil {
		return false, err
	}
	// The protected directory belongs to the operator. Refuse a changed
	// name or an unexpected third link rather than removing another file.
	for _, name := range []string{path, staged} {
		st, err := os.Lstat(name)
		if err != nil || !os.SameFile(identity, st) || st.Sys().(*syscall.Stat_t).Nlink != 2 {
			return false, errors.New("receipt publication changed")
		}
	}
	if err := unlink(staged); err != nil {
		return false, err
	}
	// The single-link receipt is now visible and startup may have read it.
	// A crash can resurrect the blocking link if this last sync fails.
	return barrier(dir) != nil, nil
}
