package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// K8 Q3b counts elapsed days from the event, even after account deletion.
const eventRetention = 400 * 24 * time.Hour

// RetentionReport counts all events in one verified snapshot. It deliberately
// exposes no actor, target, request ID or payload. Counts are for review only:
// they cannot establish whether a hold exists or authorize deletion.
type RetentionReport struct {
	CheckedAt          time.Time `json:"checked_at"`
	Cutoff             time.Time `json:"cutoff_inclusive"`
	Events             int64     `json:"events"`
	Expired            int64     `json:"at_or_beyond_400_days"`
	ExpiredPrefix      int64     `json:"expired_prefix"`
	BlockedExpired     int64     `json:"blocked_expired"`
	HoldStatus         string    `json:"hold_status"`
	DeletionAuthorized bool      `json:"deletion_authorized"`
	Future             int64     `json:"future_dated"`
	Chain              string    `json:"chain"`
}

// Retention requires a nonzero event time represented exactly by the
// signed Unix microseconds. Extra precision can change the cutoff decision
// without changing the row hash. Hash-only replay has no age policy.
func validRetentionTime(at time.Time) bool {
	return !at.IsZero() && at.Equal(time.UnixMicro(at.UnixMicro()))
}

func (r *RetentionReport) observe(at time.Time) {
	switch {
	case !at.After(r.Cutoff):
		r.Expired++
		// In sequence order the prefix can grow only while every prior
		// event also met the cutoff, even across verifier page boundaries.
		if r.ExpiredPrefix == r.Events {
			r.ExpiredPrefix++
		} else {
			r.BlockedExpired++
		}
	case at.After(r.CheckedAt):
		r.Future++
	}
	r.Events++
}

// ErrBrokenChain prevents reporting event ages derived from invalid rows.
var ErrBrokenChain = errors.New("audit: broken chain")

// CheckRetention always verifies the entire chain with a reader role. Sequence
// order alone cannot determine age after a clock correction or restore.
func CheckRetention(ctx context.Context, db *sql.DB) (RetentionReport, error) {
	review, err := ReviewRetention(ctx, db)
	return review.RetentionReport, err
}

// RetentionReview adds an optional boundary for operator review. It is
// separate from RetentionReport so strict readers keep their original schema.
type RetentionReview struct {
	RetentionReport
	Candidate *CheckpointCandidate `json:"checkpoint_candidate,omitempty"`
}

// CheckpointCandidate identifies the last row in the expired prefix. It
// is unsigned and unanchored. A zero FirstRetainedSeq means the prefix
// covers the entire snapshot.
type CheckpointCandidate struct {
	Seq              int64  `json:"seq"`
	RowHash          string `json:"row_hash"`
	FirstRetainedSeq int64  `json:"first_retained_seq,omitempty"`
}

type retentionScan struct {
	pin *rowPinWriter
	RetentionReport
	prefixHash [sha256.Size]byte
	// The initial epoch starts at zero. A retained export instead starts
	// immediately after a previously signed boundary. Counts exclude it.
	previousBoundary int64
	// Optional proposed cut, independent of the actual expired prefix.
	boundary, expiredThroughBoundary int64
}

func (s *retentionScan) add(row Row) {
	s.observe(row.OccurredAt)
	if row.Seq == s.boundary {
		s.expiredThroughBoundary = s.Expired
	}
	if s.Events == s.ExpiredPrefix {
		// Copy the verified digest before the reader advances to another row.
		copy(s.prefixHash[:], row.RowHash)
	}
}

// ReviewRetention reports a candidate only after the entire chain and
// head pass verification in the same read-only snapshot.
func ReviewRetention(ctx context.Context, db *sql.DB) (RetentionReview, error) {
	var s retentionScan
	receipt, err := verifyDatabase(ctx, db, 1, false, &s, nil)
	if err != nil {
		return RetentionReview{}, err
	}
	return s.review(receipt)
}

func (s *retentionScan) review(receipt Receipt) (RetentionReview, error) {
	if receipt.Result != ResultPassUnanchoredTail || receipt.Events != s.Events {
		return RetentionReview{}, ErrBrokenChain
	}
	s.HoldStatus = "unknown"
	s.DeletionAuthorized = false
	s.Chain = receipt.Result
	review := RetentionReview{RetentionReport: s.RetentionReport}
	if s.ExpiredPrefix > 0 {
		review.Candidate = &CheckpointCandidate{Seq: s.previousBoundary + s.ExpiredPrefix, RowHash: hex.EncodeToString(s.prefixHash[:])}
		if s.ExpiredPrefix < s.Events {
			review.Candidate.FirstRetainedSeq = review.Candidate.Seq + 1
		}
	}
	return review, nil
}
