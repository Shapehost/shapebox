//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// An additional name in checkpoint-deletions also makes older completion
// readers refuse the directory. There is deliberately no removal path.
const cleanupHoldName = "inspection.json"

// Only the first challenge creates a hold. Later D5 probes must find
// that original marker unchanged. Their fresh nonce is single-use even
// if delivery fails. A refused early probe cannot replace the marker.
type cleanupContinuation struct{ First, Previous string }

// Reserve before contacting the issuer. A failed request may already have
// committed remotely, so every outcome leaves the local hold in place.
func (f *PersistentFleet) requestCleanupInspection(ctx context.Context, t CleanupDamageTarget, continuation *cleanupContinuation, request func(context.Context, Profile, *checkpointJournal, cleanupHold, string) error) error {
	if request == nil {
		return ErrInvalid
	}
	var held *cleanupHold
	if continuation != nil {
		if !operationPattern.MatchString(continuation.First) || !operationPattern.MatchString(continuation.Previous) {
			return ErrInvalid
		}
		held = &cleanupHold{snapshotHash(t), continuation.First}
	}
	return f.withKnownCleanupDamageTarget(ctx, t, held, func(call context.Context, p Profile, j *checkpointJournal) error {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		hold := cleanupHold{snapshotHash(t), hex.EncodeToString(nonce[:])}
		if err := call.Err(); err != nil {
			return err
		}
		if held != nil {
			prior := cleanupReportRecord{challenge: continuation.Previous, continuing: true}
			if err := cleanupDamageCurrent(call, p, j, t, held, &prior); err != nil {
				return err
			}
			return request(call, p, j, *held, hold.Challenge)
		}
		const family = "checkpoint-deletions"
		if err := mkdirJournalAt(j.root, family); err != nil && !os.IsExist(err) {
			return err
		}
		dir, err := openPrivateJournalBeneath(j.root, family)
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = syncJournalDir(j.root); err != nil {
			return err
		}
		if err = writeExclusiveAt(dir, cleanupHoldName, hold); err != nil {
			return err
		}
		if err = sameJournalEntry(j.root, family, dir); err != nil {
			return err
		}
		if err = cleanupDamageCurrent(call, p, j, t, &hold, nil); err != nil {
			return err
		}
		if err = call.Err(); err != nil {
			return err
		}
		return request(call, p, j, hold, hold.Challenge)
	})
}

func (f *PersistentFleet) inspectGrantedCleanupDamage(ctx context.Context, t CleanupDamageTarget, public string, continuation *cleanupContinuation, fetch fetchDamageInspection, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (CleanupInspection, checkpoint.DamageDiagnosis, error) {
	var inspection CleanupInspection
	var diagnosis checkpoint.DamageDiagnosis
	if public == "" || fetch == nil || observe == nil {
		return inspection, diagnosis, ErrInvalid
	}
	previous := ""
	if continuation != nil {
		previous = continuation.Previous
	}
	err := f.requestCleanupInspection(ctx, t, continuation, func(call context.Context, p Profile, j *checkpointJournal, hold cleanupHold, challenge string) error {
		q, err := receiveCleanupInspection(call, t, public, challenge, hold.Challenge, previous, fetch)
		if err != nil {
			return err
		}
		if snapshotHash(q.Target) != hold.TargetSHA256 {
			return ErrInvalid
		}
		read, cancel := context.WithDeadline(call, q.ExpiresAt)
		defer cancel()
		var prior *cleanupReportRecord
		if previous != "" {
			prior = &cleanupReportRecord{challenge: previous, continuing: true, issued: q.IssuedAt}
		}
		if err = cleanupDamageCurrent(read, p, j, t, &hold, prior); err != nil {
			return err
		}
		d, err := readCleanupDamageLocked(read, p, j, t, &hold, observe)
		if err != nil {
			return err
		}
		if !d.Valid() || d.Class == checkpoint.DamageIntact || d.ObservedAt.Before(q.IssuedAt) || !d.ObservedAt.Before(q.ExpiresAt) || !time.Now().Before(q.ExpiresAt) {
			return ErrRecoveryRequired
		}
		if err = read.Err(); err != nil {
			return err
		}
		raw, err := cleanupReportMessage(q, d)
		if err != nil {
			return err
		}
		if err = persistCleanupReport(read, p, j, t, hold, challenge, raw); err != nil {
			return err
		}
		inspection, diagnosis = q, d
		return nil
	})
	return inspection, diagnosis, err
}
