package hostruntime

import (
	"context"
	"path/filepath"
)

// scanJournal is scanJournalAt of the journal directory at path, for tests
// that name a journal by path: its parent is pinned and the journal opened
// below it and checked as a private journal, as openOperationsJournal does.
// The product scans below the descriptor it opened (SEC-90 slice 5a).
func scanJournal(ctx context.Context, path string, allowEmpty, durable bool, scope journalScope) (*journalRecords, error) {
	root, e := openJournalRoot(filepath.Dir(path))
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	defer root.Close()
	dir, e := openPrivateJournalBeneath(root, filepath.Base(path))
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	defer dir.Close()
	return scanJournalAt(ctx, dir, allowEmpty, durable, scope)
}
