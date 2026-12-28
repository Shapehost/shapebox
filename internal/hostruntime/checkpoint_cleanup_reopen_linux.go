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
		if err = cleanupDamageCurrent(call, p, j, t, &hold); err != nil {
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
func (f *PersistentFleet) recoverCleanupContinuation(ctx context.Context, t CleanupDamageTarget, fetch func(context.Context, []byte) (io.ReadCloser, error)) (*cleanupContinuation, error) {
	first, err := f.reopenCleanupHold(ctx, t)
	if err != nil {
		return nil, err
	}
	p, err := receiveCleanupProgress(ctx, t, first, fetch)
	if err != nil {
		return nil, err
	}
	if !p.D5Due {
		return nil, ErrRecoveryRequired
	}
	return &cleanupContinuation{First: first, Previous: p.LatestChallenge}, nil
}
