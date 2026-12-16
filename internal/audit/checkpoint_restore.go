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
	out, err := reviewRestoredSource(ctx, db, installation, firstKey, checkpoints, backup, nil)
	return out.RestoredSourceReview, err
}

// RestoredSourceRetentionReview counts ages only through the backup.
// Checkpoints lost with the source provide no evidence of event ages.
type RestoredSourceRetentionReview struct {
	RestoredSourceReview
	RetentionReview
}

// ReviewRestoredSourceRetention uses the same independent inputs and
// pre-append requirements as ReviewRestoredSource. It checks signatures
// across the full source history and counts restored events against the
// database clock in the same read-only snapshot that verifies the backup.
// The candidate remains unsigned. No deletion or hold release is authorized.
// Any failure discards both the source and age evidence.
func ReviewRestoredSourceRetention(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, backup SignedCheckpoint) (RestoredSourceRetentionReview, error) {
	return reviewRestoredSource(ctx, db, installation, firstKey, checkpoints, backup, &retentionScan{})
}

func reviewRestoredSource(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, backup SignedCheckpoint, scan *retentionScan) (RestoredSourceRetentionReview, error) {
	checkpoints = slices.Clone(checkpoints)
	if err := verifySignatures(ctx, installation, firstKey, checkpoints); err != nil {
		return RestoredSourceRetentionReview{}, err
	}
	i := slices.Index(checkpoints, backup)
	if i < 0 {
		return RestoredSourceRetentionReview{}, checkpointError(backup.Seq, "anchor_mismatch", ErrCheckpointMismatch)
	}
	remaining := checkpointCursor(checkpoints[:i+1])
	receipt, err := verifyDatabase(ctx, db, 1, false, scan, remaining.check)
	if err != nil {
		return RestoredSourceRetentionReview{}, err
	}
	coverage, err := remaining.finish(receipt, backup.Seq)
	if err != nil {
		return RestoredSourceRetentionReview{}, err
	}
	// A continuation may itself be valid source history. It cannot be
	// part of this snapshot, even if a later signed checkpoint matches.
	if coverage.UnsignedEvents != 0 {
		return RestoredSourceRetentionReview{}, checkpointError(backup.Seq+1, "anchor_mismatch", ErrCheckpointMismatch)
	}
	var out RestoredSourceRetentionReview
	if scan != nil {
		out.RetentionReview, err = scan.review(receipt)
		if err != nil {
			return RestoredSourceRetentionReview{}, err
		}
	}
	out.BackupSeq = backup.Seq
	if lost := checkpoints[i+1:]; len(lost) > 0 {
		out.LostWithSource.Count = len(lost)
		out.LostWithSource.FirstSeq = lost[0].Seq
		out.LostWithSource.LastSeq = lost[len(lost)-1].Seq
	}
	return out, nil
}
