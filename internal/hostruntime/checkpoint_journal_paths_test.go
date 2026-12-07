package hostruntime

// Path forms kept for the tests' fixtures only (SEC-90 slice 3): the helper
// itself checks and reads the persistent-checkpoints journal below a held
// descriptor (checkpointJournal).

import (
	"os"
	"path/filepath"
	"syscall"
)

// checkpointResumeFence is checkpointResumeFenceIn for the journal directory
// at path dir: opened once without following a final symlink, then fenced
// below its descriptor. A missing directory fences nothing.
func checkpointResumeFence(dir, id string) error {
	root, err := openJournalRoot(filepath.Dir(dir))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrRecoveryRequired
	}
	defer root.Close()
	d, err := openJournalAt(root, filepath.Base(dir), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrRecoveryRequired
	}
	defer d.Close()
	return checkpointResumeFenceAt(d, id)
}
