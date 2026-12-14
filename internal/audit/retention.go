package audit

import (
	"context"
	"database/sql"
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
	var r RetentionReport
	receipt, err := verifyDatabase(ctx, db, 1, false, &r)
	if err != nil {
		return RetentionReport{}, err
	}
	if receipt.Result != ResultPassUnanchoredTail || receipt.Events != r.Events {
		return RetentionReport{}, ErrBrokenChain
	}
	r.HoldStatus = "unknown"
	r.DeletionAuthorized = false
	r.Chain = receipt.Result
	return r, nil
}
