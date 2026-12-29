//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Hold the source lock through preparation. Release the fleet lock
// after publishing the reservation and creating the private workspace.
// The callback already holds the owner lock. Never wait here for a
// fleet user that could be waiting for this owner. The trust provider
// must read a local snapshot without acquiring either lock.
func (f *PersistentFleet) claimDamageSuccessor(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error), trust func() damageGrantTrust, request damageGrantRequest, hook func(string) error) error {
	return f.withAuthorizedDamagePair(ctx, cmd, observe, trust, request, func(ctx context.Context, dir int, pins [2]coldDiskPin, authorized damageAuthority) error {
		var fleet, workspace *os.File
		var j *checkpointJournal
		var prepare func() error
		defer func() {
			if workspace != nil {
				workspace.Close()
			}
			if j != nil {
				j.Close()
			}
			if fleet != nil {
				fleet.Close()
			}
		}()
		err := f.withDamageFleetLock(func() error {
			var err error
			if f.closed || ctx.Err() != nil {
				return ErrRecoveryRequired
			}
			fleet, err = f.pinFleet()
			if err != nil {
				return err
			}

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
			j, err = openCheckpointJournalIn(int(ws.Fd()), p.Workspace)
			if err != nil {
				return err
			}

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
			liveFleet := func() bool {
				live, e := openOwnershipPath(f.dir, unix.O_RDONLY|unix.O_DIRECTORY)
				if e != nil {
					return false
				}
				defer unix.Close(live)
				return sameColdDirectory(live, int(fleet.Fd()))
			}
			if sameJournalEntry(fleet, source.Owner, j.root) != nil || sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
				return ErrRecoveryRequired
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			// Do not consume the last directory slot or adopt an old workspace.
			files, err := listJournalAt(fleet, 2048)
			if err != nil || !damageFleetRoom(len(files)) {
				return ErrRecoveryRequired
			}
			if _, err = lstatJournalAt(fleet, target.Owner); !os.IsNotExist(err) {
				return ErrRecoveryRequired
			}
			raw, err := json.Marshal(claim)
			if err != nil {
				return err
			}
			var stamp unix.Stat_t
			name := id + damageClaimSuffix
			if err = authorized(nil); err != nil {
				return err
			}
			if !liveFleet() {
				return ErrRecoveryRequired
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			if err = writeExclusivePinnedAt(j.dir, name, claim, &stamp); err != nil {
				return err
			}
			expected := damagePin(stamp, raw)
			if err = receiptHook(hook, "claim"); err != nil {
				return err
			}
			check := func() error {
				if err := authorized(&claim); err != nil {
					return err
				}
				_, actual, err := readDamageRecord(j.dir, name)
				if err != nil || actual != expected || sameJournalEntry(fleet, source.Owner, j.root) != nil || sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
					return ErrRecoveryRequired
				}
				if !liveFleet() || workspace != nil && sameJournalEntry(fleet, target.Owner, workspace) != nil {
					return ErrRecoveryRequired
				}
				return ctx.Err()
			}
			if err = check(); err != nil {
				return err
			}
			if err = mkdirJournalAt(fleet, target.Owner); err != nil {
				return err
			}
			if err = syncJournalDir(fleet); err != nil {
				return err
			}
			workspace, err = openPrivateJournalBeneath(fleet, target.Owner)
			if err != nil {
				return err
			}
			targetProfile := f.ownerProfile(target)
			prepare = func() error {
				if err := receiptHook(hook, "workspace"); err != nil {
					return err
				}
				_, err := allocateDamageDisks(ctx, targetProfile, workspace, cmd, dir, pins, expected, check)
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		return prepare()
	})
}

func (f *PersistentFleet) withDamageFleetLock(write func() error) error {
	if !f.mu.TryLock() {
		return ErrBusy
	}
	defer f.mu.Unlock()
	return write()
}

// Publication must recheck the route slot after any intervening writers.
func damageFleetRoom(existing int) bool { return existing <= 2048-2 }
