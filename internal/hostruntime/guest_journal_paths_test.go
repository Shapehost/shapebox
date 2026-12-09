package hostruntime

import (
	"os"
	"path/filepath"
)

// Path wrappers of the guest exec and guest file journals for tests. The
// product creates and writes both journals below the descriptor
// createTrustedJournalAt returns (SEC-90); the fixtures still name them by
// path.

// createTrustedJournal is createTrustedJournalAt, returning the path.
func createTrustedJournal(workspace, name string) (string, error) {
	dir, e := createTrustedJournalAt(workspace, name)
	if e != nil {
		return "", e
	}
	dir.Close()
	return filepath.Join(workspace, name), nil
}

// execDirectory creates the guest exec journal directory beneath the
// workspace and returns its path. The product creates it below the
// workspace it pinned (createTrustedJournalAt, createTrustedBeneath).
func execDirectory(workspace string) (string, error) {
	return createTrustedJournal(workspace, "guest-exec")
}

// fileDirectory creates the guest file journal directory beneath the
// workspace and returns its path.
func fileDirectory(workspace string) (string, error) {
	return createTrustedJournal(workspace, "guest-files")
}

// preserveExecTerminal is preserveExecTerminalAt below the journal at dir.
func preserveExecTerminal(dir string, in guestExecIntent) error {
	if in.Version != 2 {
		return nil
	}
	journal, err := openExecJournal(dir)
	if err != nil {
		return err
	}
	defer journal.Close()
	return preserveExecTerminalAt(journal, in)
}

// Path wrappers of the exec retirement directory for tests. The product
// pins the workspace once per operation and reads and writes the directory
// below it (execRetirementJournal, SEC-90 slice 4).

// readExecRetirementWithSync is readExecRetirement with the directory
// barrier syncDirectory.
func readExecRetirementWithSync(workspace string, syncDirectory func(*os.File) error) (*execRetirementState, error) {
	j, err := openExecRetirement(workspace)
	if err != nil {
		return nil, err
	}
	defer j.Close()
	return j.read(syncDirectory)
}

// writeExecRetirement publishes next below a freshly pinned workspace.
func writeExecRetirement(workspace string, old, next *execRetirementState) error {
	return writeExecRetirementWithSync(workspace, old, next, syncJournalDir)
}

// writeExecRetirementWithSync is writeExecRetirement with the directory
// barrier syncDirectory.
func writeExecRetirementWithSync(workspace string, old, next *execRetirementState, syncDirectory func(*os.File) error) error {
	j, err := openExecRetirement(workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	return j.write(old, next, syncDirectory)
}
