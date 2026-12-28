//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// An additional name in checkpoint-deletions also makes older completion
// readers refuse the directory. There is deliberately no removal path.
const cleanupHoldName = "inspection.json"

type cleanupHold struct {
	TargetSHA256 string
	Challenge    string
}

// Reserve before contacting the issuer. A failed request may already have
// committed remotely, so every outcome leaves the local hold in place.
func (f *PersistentFleet) requestCleanupInspection(ctx context.Context, t CleanupDamageTarget, request func(context.Context, Profile, *checkpointJournal, cleanupHold) error) error {
	if request == nil {
		return ErrInvalid
	}
	return f.withCleanupDamageTarget(ctx, t, func(call context.Context, p Profile, j *checkpointJournal) error {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		hold := cleanupHold{snapshotHash(t), hex.EncodeToString(nonce[:])}
		if err := call.Err(); err != nil {
			return err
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
		if err = cleanupDamageCurrent(call, p, j, t, &hold); err != nil {
			return err
		}
		if err = call.Err(); err != nil {
			return err
		}
		return request(call, p, j, hold)
	})
}

// The transport receives only a challenge. It cannot run the diagnostic
// or choose a replacement for the locally selected deletion.
type fetchCleanupInspection func(context.Context, string) (CleanupInspection, executiongrant.Grant, error)

func (f *PersistentFleet) inspectGrantedCleanupDamage(ctx context.Context, t CleanupDamageTarget, public string, fetch fetchCleanupInspection, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (CleanupInspection, checkpoint.DamageDiagnosis, error) {
	var inspection CleanupInspection
	var diagnosis checkpoint.DamageDiagnosis
	if public == "" || fetch == nil || observe == nil {
		return inspection, diagnosis, ErrInvalid
	}
	err := f.requestCleanupInspection(ctx, t, func(call context.Context, p Profile, j *checkpointJournal, hold cleanupHold) error {
		q, g, err := fetch(call, hold.Challenge)
		if err != nil {
			return err
		}
		c := t.Cleanup
		if snapshotHash(q.Target) != hold.TargetSHA256 || q.VerifyGrant(public, c.NodeID, c.NodeGenerationSHA256, hold.Challenge, g, time.Now().UTC()) != nil {
			return ErrInvalid
		}
		read, cancel := context.WithDeadline(call, q.ExpiresAt)
		defer cancel()
		if err = cleanupDamageCurrent(read, p, j, t, &hold); err != nil {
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
		inspection, diagnosis = q, d
		return nil
	})
	return inspection, diagnosis, err
}
