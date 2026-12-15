package audit

import (
	"context"
	"database/sql"
	"errors"
	"iter"
	"slices"
	"time"
)

// ExpiryReview describes a hypothetical cut after Boundary. Counts cover
// only events after PreviousBoundary (zero for a full chain). Setting both
// to the same sequence keeps every supplied event. Both counts of age
// conflicts can be positive after a clock correction.
type ExpiryReview struct {
	RetentionReport
	PreviousBoundary   int64 `json:"previous_boundary,omitempty"`
	Boundary           int64 `json:"boundary"`
	WouldRemoveYounger int64 `json:"would_remove_younger"`
	WouldKeepExpired   int64 `json:"would_keep_expired"`
}

// ReviewDatabaseExpiryBoundary models a proposed cut through boundary in a
// single read-only PostgreSQL snapshot from genesis. Use a reader role and
// the complete, fresh independent history required by VerifyCheckpoints.
// Both the head and the proposed last removed event must be signed. Zero
// keeps all events. Inspect both age counts and Future even on success.
// The database clock determines ages. This never authorizes deletion.
func ReviewDatabaseExpiryBoundary(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, boundary int64) (ExpiryReview, error) {
	return reviewDatabaseExpiryBoundary(ctx, db, installation, firstKey, checkpoints, 0, boundary)
}

// ReviewDatabaseRetainedExpiryBoundary rehearses a later cut in the initial
// epoch. Supply the previous last removed sequence independently and the
// complete, fresh signed history through the database head. Both boundaries
// and the head must be signed. Equal boundaries keep all remaining events.
//
// A reader role scans only rows after previous, even if the earlier rows
// still exist. The database clock and head come from one read-only snapshot.
// Earlier signatures establish key succession only. This cannot verify
// omitted rows, establish erasure, resolve holds or authorize deletion.
func ReviewDatabaseRetainedExpiryBoundary(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, previous, boundary int64) (ExpiryReview, error) {
	if previous <= 0 || boundary < previous {
		return ExpiryReview{}, errors.New("audit: invalid retained expiry range")
	}
	return reviewDatabaseExpiryBoundary(ctx, db, installation, firstKey, checkpoints, previous, boundary)
}

func reviewDatabaseExpiryBoundary(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, previous, boundary int64) (ExpiryReview, error) {
	if len(checkpoints) > maxCheckpoints {
		return ExpiryReview{}, errors.New("audit: invalid expiry review inputs")
	}
	scan := retentionScan{previousBoundary: previous, boundary: boundary}
	review, err := verifyCheckpoints(ctx, db, installation, firstKey, checkpoints, &scan)
	if err != nil {
		return ExpiryReview{}, err
	}
	return scan.expiry(review.RetentionReport, review.CheckpointReview)
}

// Call only after verifying the entire signature history. Start both
// database and export reviews with the same signed predecessor, including
// when no subsequent row exists to carry its hash.
func (s *retentionScan) replay(checkpoints []SignedCheckpoint) (*Verifier, checkpointCursor, error) {
	if s.boundary != 0 && !slices.ContainsFunc(checkpoints, func(c SignedCheckpoint) bool { return c.Seq == s.boundary }) {
		return nil, nil, checkpointError(s.boundary, "anchor_mismatch", ErrCheckpointMismatch)
	}
	if s.previousBoundary == 0 {
		return NewVerifier(1), checkpoints, nil
	}
	i := slices.IndexFunc(checkpoints, func(c SignedCheckpoint) bool { return c.Seq == s.previousBoundary })
	if i < 0 {
		return nil, nil, checkpointError(s.previousBoundary, "anchor_mismatch", ErrCheckpointMismatch)
	}
	v, err := verifierAfter(checkpoints[i])
	if err != nil {
		return nil, nil, err
	}
	return v, checkpoints[i+1:], nil
}

func (s *retentionScan) expiry(report RetentionReport, coverage CheckpointReview) (ExpiryReview, error) {
	head := s.previousBoundary + report.Events
	if coverage.UnsignedEvents != 0 || coverage.LastSignedSeq != head {
		return ExpiryReview{}, checkpointError(head, "anchor_mismatch", ErrCheckpointMismatch)
	}
	return ExpiryReview{
		RetentionReport:    report,
		PreviousBoundary:   s.previousBoundary,
		Boundary:           s.boundary,
		WouldRemoveYounger: s.boundary - s.previousBoundary - s.expiredThroughBoundary,
		WouldKeepExpired:   report.Expired - s.expiredThroughBoundary,
	}, nil
}

// ReviewExpiryBoundary streams a complete initial-epoch export from genesis.
// The caller supplies a trusted observation time and independently retained,
// complete and fresh checkpoint history ending at the export's signed head.
// A nonzero proposed boundary must itself be signed. A nil error establishes
// integrity only: inspect both counts and Future. Holds remain unknown.
// This function performs no storage operations and never authorizes deletion.
func ReviewExpiryBoundary(ctx context.Context, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, checkedAt time.Time, boundary int64, rows iter.Seq2[Row, error]) (ExpiryReview, error) {
	return reviewExpiryBoundary(ctx, installation, firstKey, checkpoints, checkedAt, 0, boundary, rows)
}

// ReviewRetainedExpiryBoundary models a second cut in a retained initial-epoch
// export. Supply the previous last removed sequence independently, the entire
// fresh checkpoint history through the signed head, and all subsequent rows.
// The prior boundary, proposed boundary and head must each be signed. Earlier
// checkpoints establish key succession only. This cannot verify removed rows,
// resolve holds, prove erasure or authorize deletion.
func ReviewRetainedExpiryBoundary(ctx context.Context, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, checkedAt time.Time, previous, boundary int64, rows iter.Seq2[Row, error]) (ExpiryReview, error) {
	if previous <= 0 || boundary < previous {
		return ExpiryReview{}, errors.New("audit: invalid retained expiry range")
	}
	return reviewExpiryBoundary(ctx, installation, firstKey, checkpoints, checkedAt, previous, boundary, rows)
}

func reviewExpiryBoundary(ctx context.Context, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, checkedAt time.Time, previous, boundary int64, rows iter.Seq2[Row, error]) (ExpiryReview, error) {
	if rows == nil || checkedAt.IsZero() || len(checkpoints) > maxCheckpoints {
		return ExpiryReview{}, errors.New("audit: invalid expiry review inputs")
	}
	checkpoints = slices.Clone(checkpoints)
	if err := verifySignatures(ctx, installation, firstKey, checkpoints); err != nil {
		return ExpiryReview{}, err
	}
	scan := retentionScan{previousBoundary: previous, boundary: boundary}
	v, remaining, err := scan.replay(checkpoints)
	if err != nil {
		return ExpiryReview{}, err
	}
	head := checkpoints[len(checkpoints)-1]
	scan.CheckedAt = checkedAt.UTC()
	scan.Cutoff = scan.CheckedAt.Add(-eventRetention)
	for row, err := range rows {
		if err != nil {
			return ExpiryReview{}, err
		}
		if err := ctx.Err(); err != nil {
			return ExpiryReview{}, err
		}
		// The signed hash covers Unix microseconds only. An unauthenticated
		// fraction of a microsecond could move an event past the cutoff.
		if row.Seq > head.Seq || row.OccurredAt.IsZero() || !row.OccurredAt.Equal(time.UnixMicro(row.OccurredAt.UnixMicro())) {
			return ExpiryReview{}, checkpointError(row.Seq, KindRowInvalid, ErrBrokenChain)
		}
		v.Add(row)
		if v.Failed() {
			break
		}
		if err := remaining.check(row); err != nil {
			return ExpiryReview{}, err
		}
		scan.add(row)
	}
	if err := ctx.Err(); err != nil {
		return ExpiryReview{}, err
	}
	receipt := v.Finish(head.Seq, head.RowHash[:])
	coverage, err := remaining.finish(receipt, head.Seq)
	if err != nil {
		return ExpiryReview{}, err
	}
	review, err := scan.review(receipt)
	if err != nil {
		return ExpiryReview{}, err
	}
	return scan.expiry(review.RetentionReport, coverage)
}
