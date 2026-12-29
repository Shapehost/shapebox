package checkpoint

import (
	"context"
	"time"
)

// InspectCleanupDamage observes the current, unclaimed suspend during a
// tenant delete. The caller pins the original manifest and source exit and
// observes both retained disks under the owner lock. This reader cannot
// retire or collect anything. An unreadable ownership journal yields only
// the separate operator hold, never a verified source exit.
func (s *Reader) InspectCleanupDamage(ctx context.Context, m Manifest, exit ExitProof, root, data SourceDiskObservation) (DamageDiagnosis, error) {
	raw, err := manifestBytes(m)
	if err != nil || !exitValid(&exit, m, m.Source.StartOperationID, m.Source.StartCommandSHA256) || !validSourceDisk(root) || !validSourceDisk(data) {
		return DamageDiagnosis{}, ErrInvalid
	}
	var d DamageDiagnosis
	err = s.withLockedNoSweep(ctx, func(fd int) error {
		if err := requireNoDamageCollection(fd, m.CheckpointID); err != nil {
			return err
		}
		fresh, err := diagnoseDamageLocked(ctx, fd, m, raw)
		if err != nil {
			return err
		}
		fresh.Trigger, fresh.SourceRoot, fresh.SourceData = DamageTriggerCleanup, root, data
		fresh.Class = DeriveDamageClass(fresh.Objects, fresh.Directory)
		fresh.ObservedAt = time.Now().UTC()
		if !DamageJournalHold(fresh) {
			if !CleanupDamageSourceExitMatches(fresh, m, exit) {
				return ErrRecoveryRequired
			}
			if err := verifyDamageSourceExitLocked(ctx, fd, m, fresh, exit); err != nil {
				return err
			}
		}
		if err := requireNoDamageCollection(fd, m.CheckpointID); err != nil {
			return err
		}
		d = fresh
		return ctx.Err()
	})
	if err != nil {
		return DamageDiagnosis{}, err
	}
	return d, nil
}
