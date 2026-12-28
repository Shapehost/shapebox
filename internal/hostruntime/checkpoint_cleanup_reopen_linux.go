//go:build linux

package hostruntime

import (
	"context"
	"io"
)

// reopenCleanupHold recovers only the original nonce for a status lookup.
// Never recreate a missing marker or infer that an inspection may proceed.
func (f *PersistentFleet) reopenCleanupHold(ctx context.Context, t CleanupDamageTarget) (string, error) {
	var first string
	err := f.withCleanupDamageTarget(ctx, t, func(call context.Context, p Profile, j *checkpointJournal) error {
		const family = "checkpoint-deletions"
		dir, err := openPrivateJournalBeneath(j.root, family)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer dir.Close()
		raw, err := readCheckpointCleanupDataAt(dir, cleanupHoldName)
		if err != nil {
			return ErrRecoveryRequired
		}
		hold, err := decodeCleanupHold(raw, t)
		if err != nil {
			return err
		}
		if err = cleanupDamageCurrent(call, p, j, t, &hold, nil); err != nil {
			return err
		}
		if sameJournalEntry(j.root, family, dir) != nil {
			return ErrRecoveryRequired
		}
		if err = call.Err(); err != nil {
			return err
		}
		first = hold.Challenge
		return nil
	})
	return first, err
}

// Release the owner lock before fetching status. The next inspection
// reopens the exact original marker under lock before requesting a grant.
func (f *PersistentFleet) recoverCleanupProgress(ctx context.Context, t CleanupDamageTarget, fetch func(context.Context, []byte) (io.ReadCloser, error)) (cleanupProgress, error) {
	first, err := f.reopenCleanupHold(ctx, t)
	if err != nil {
		return cleanupProgress{}, err
	}
	return receiveCleanupProgress(ctx, t, first, fetch)
}

// A pending row permits delivery of existing bytes only. The store
// checks expiry again under lock even if status changed in transit.
func (f *PersistentFleet) recoverPendingCleanupReport(ctx context.Context, t CleanupDamageTarget, fetch func(context.Context, []byte) (io.ReadCloser, error)) ([]byte, error) {
	p, err := f.recoverCleanupProgress(ctx, t, fetch)
	if err != nil {
		return nil, err
	}
	if p.State != "pending" {
		return nil, ErrRecoveryRequired
	}
	return f.reopenCleanupReport(ctx, t, p.FirstChallenge, p.LatestChallenge)
}

func (f *PersistentFleet) recoverCleanupContinuation(ctx context.Context, t CleanupDamageTarget, fetch func(context.Context, []byte) (io.ReadCloser, error)) (*cleanupContinuation, error) {
	p, err := f.recoverCleanupProgress(ctx, t, fetch)
	if err != nil {
		return nil, err
	}
	if !p.D5Due {
		return nil, ErrRecoveryRequired
	}
	return &cleanupContinuation{First: p.FirstChallenge, Previous: p.LatestChallenge}, nil
}
