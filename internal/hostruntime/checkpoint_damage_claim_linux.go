//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Internal claim-only trial. Hold the source lock through the write.
// The callback already holds the owner lock. Never wait here for a
// fleet user that could be waiting for this owner. The trust provider
// must read a local snapshot without acquiring either lock.
func (f *PersistentFleet) claimDamageSuccessor(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error), trust func() damageGrantTrust, request damageGrantRequest) error {
	return f.withAuthorizedDamagePair(ctx, cmd, observe, trust, request, func(ctx context.Context, _ int, _ [2]coldDiskPin, authorized damageAuthority) error {
		return f.withDamageFleetLock(func() error {
			if f.closed || ctx.Err() != nil {
				return ErrRecoveryRequired
			}
			fleet, err := f.pinFleet()
			if err != nil {
				return err
			}
			defer fleet.Close()
			entries, err := f.entriesAt(fleet)
			if err != nil {
				return err
			}
			target, err := f.planDamageSuccessor(fleet, entries, cmd)
			if err != nil {
				return err
			}
			claim := damageRecoveryClaim{Version: 1, Command: cmd, Target: target, TargetSHA256: snapshotHash(target)}
			if !claim.valid() {
				return ErrRecoveryRequired
			}
			resume := cmd.Candidate.Fence.Command.Resume()
			id := resume.Identity.OperationID
			source := entries[resume.Manifest.Source.StartOperationID]
			p := f.ownerProfile(source)
			ws, err := openJournalBeneath(fleet, source.Owner)
			if err != nil {
				return err
			}
			defer ws.Close()
			if checkFleetPin(ws) != nil {
				return ErrRecoveryRequired
			}
			j, err := openCheckpointJournalIn(int(ws.Fd()), p.Workspace)
			if err != nil {
				return err
			}
			defer j.Close()
			g, err := readCheckpointDamageProjectionIn(ctx, j, p, resume)
			if err != nil {
				return err
			}
			if g.damageClaim != nil || len(g.damageFenced) != 1 || g.damageFenced[id].SHA256() != cmd.Candidate.FenceSHA256 {
				return ErrRecoveryRequired
			}
			latest, err := currentSuspendedCapture(g)
			if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
				return ErrRecoveryRequired
			}
			if _, err = checkpointDamageFenceAdmissible(p, resume, g); err != nil {
				return err
			}
			names, err := j.names(8192)
			if err != nil || len(names) >= 8192 {
				return ErrRecoveryRequired
			}

			if err = f.admitDamageClaim(fleet, entries, source, target, g); err != nil {
				return err
			}
			if err = f.rootHistoryAdmission(); err != nil {
				return err
			}
			if err = j.sync(); err != nil {
				return err
			}
			if err = authorized(nil); err != nil {
				return err
			}
			if sameJournalEntry(fleet, source.Owner, j.root) != nil || sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
				return ErrRecoveryRequired
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			return j.write(id+damageClaimSuffix, claim)
		})
	})
}

func (f *PersistentFleet) withDamageFleetLock(write func() error) error {
	if !f.mu.TryLock() {
		return ErrBusy
	}
	defer f.mu.Unlock()
	return write()
}
