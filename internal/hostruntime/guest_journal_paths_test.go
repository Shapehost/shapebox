package hostruntime

// Path wrappers of the guest exec and guest file journals for tests. The
// product creates and writes both journals below the descriptor
// createTrustedJournalAt returns (SEC-90); the fixtures still name them by
// path.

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
