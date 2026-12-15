package audit

import (
	"context"
	"errors"
	"iter"
	"slices"
	"time"
)

// ExpiryReview describes a hypothetical cut after Boundary. Zero keeps
// every event. Both counts can be positive after a clock correction.
type ExpiryReview struct {
	RetentionReport
	Boundary           int64 `json:"boundary"`
	WouldRemoveYounger int64 `json:"would_remove_younger"`
	WouldKeepExpired   int64 `json:"would_keep_expired"`
}

// ReviewExpiryBoundary streams a complete initial-epoch export from genesis.
// The caller supplies a trusted observation time and independently retained,
// complete and fresh checkpoint history ending at the export's signed head.
// A nonzero proposed boundary must itself be signed. A nil error establishes
// integrity only: inspect both counts and Future. Holds remain unknown.
// This function performs no storage operations and never authorizes deletion.
func ReviewExpiryBoundary(ctx context.Context, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, checkedAt time.Time, boundary int64, rows iter.Seq2[Row, error]) (ExpiryReview, error) {
	if rows == nil || checkedAt.IsZero() || len(checkpoints) > maxCheckpoints {
		return ExpiryReview{}, errors.New("audit: invalid expiry review inputs")
	}
	checkpoints = slices.Clone(checkpoints)
	if err := verifySignatures(ctx, installation, firstKey, checkpoints); err != nil {
		return ExpiryReview{}, err
	}
	if boundary != 0 && !slices.ContainsFunc(checkpoints, func(c SignedCheckpoint) bool { return c.Seq == boundary }) {
		return ExpiryReview{}, checkpointError(boundary, "anchor_mismatch", ErrCheckpointMismatch)
	}
	head := checkpoints[len(checkpoints)-1]
	remaining := checkpointCursor(checkpoints)
	v := NewVerifier(1)
	var scan retentionScan
	scan.CheckedAt = checkedAt.UTC()
	scan.Cutoff = scan.CheckedAt.Add(-eventRetention)
	var expiredThroughBoundary int64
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
		if row.Seq == boundary {
			expiredThroughBoundary = scan.Expired
		}
	}
	if err := ctx.Err(); err != nil {
		return ExpiryReview{}, err
	}
	receipt := v.Finish(head.Seq, head.RowHash[:])
	if _, err := remaining.finish(receipt, head.Seq); err != nil {
		return ExpiryReview{}, err
	}
	review, err := scan.review(receipt)
	if err != nil {
		return ExpiryReview{}, err
	}
	return ExpiryReview{
		RetentionReport:    review.RetentionReport,
		Boundary:           boundary,
		WouldRemoveYounger: boundary - expiredThroughBoundary,
		WouldKeepExpired:   scan.Expired - expiredThroughBoundary,
	}, nil
}
