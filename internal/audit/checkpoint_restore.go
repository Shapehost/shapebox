package audit

import (
	"context"
	"database/sql"
	"slices"
)

// RestoredSourceReview covers only the initial unpruned source epoch.
// LostWithSource counts later signed checkpoints, not events. Its first
// and last sequence are both zero if there were no later checkpoints.
type RestoredSourceReview struct {
	BackupSeq      int64
	LostWithSource struct {
		Count             int
		FirstSeq, LastSeq int64
	}
}

// ReviewRestoredSource checks the read-only, pre-append snapshot of a
// restored backup. The caller must independently associate backup with
// the verified backup manifest. Never infer it from the restored database.
// The complete external source history must include that exact checkpoint.
// Later anchors require valid signatures even though their rows are absent.
// This neither establishes the age or freshness of those inputs nor starts
// a new epoch, checks MACs or authorizes pruning.
func ReviewRestoredSource(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, backup SignedCheckpoint) (RestoredSourceReview, error) {
	checkpoints = slices.Clone(checkpoints)
	if err := verifySignatures(ctx, installation, firstKey, checkpoints); err != nil {
		return RestoredSourceReview{}, err
	}
	i := slices.Index(checkpoints, backup)
	if i < 0 {
		return RestoredSourceReview{}, checkpointError(backup.Seq, "anchor_mismatch", ErrCheckpointMismatch)
	}
	remaining := checkpointCursor(checkpoints[:i+1])
	receipt, err := verifyDatabase(ctx, db, 1, false, nil, remaining.check)
	if err != nil {
		return RestoredSourceReview{}, err
	}
	coverage, err := remaining.finish(receipt, backup.Seq)
	if err != nil {
		return RestoredSourceReview{}, err
	}
	// A continuation may itself be valid source history. It cannot be
	// part of this snapshot, even if a later signed checkpoint matches.
	if coverage.UnsignedEvents != 0 {
		return RestoredSourceReview{}, checkpointError(backup.Seq+1, "anchor_mismatch", ErrCheckpointMismatch)
	}
	out := RestoredSourceReview{BackupSeq: backup.Seq}
	if lost := checkpoints[i+1:]; len(lost) > 0 {
		out.LostWithSource.Count = len(lost)
		out.LostWithSource.FirstSeq = lost[0].Seq
		out.LostWithSource.LastSeq = lost[len(lost)-1].Seq
	}
	return out, nil
}
