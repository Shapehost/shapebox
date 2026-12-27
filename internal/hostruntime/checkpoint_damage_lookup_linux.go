//go:build linux

package hostruntime

import (
	"context"
	"os"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Observation only. A successful lookup cannot renew a grant, create a
// route, adopt an incomplete target or return boot authority.
func (f *PersistentFleet) lookupPreparedDamage(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error)) error {
	hash := cmd.SHA256()
	if hash == "" || observe == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	resume := cmd.Candidate.Fence.Command.Resume()
	m, done, call, err := f.checkpointDamageProbeManager(ctx, resume)
	if err != nil {
		return err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	source := resume.Manifest.Source
	if profileHash(m.p) != resume.ProfileSHA256 || (m.session != nil && m.active.OperationID != source.StartOperationID) {
		return ErrRecoveryRequired
	}
	if err = m.checkpointAbortLock(call); err != nil {
		return err
	}
	type snapshot struct {
		fleet, owner, journal, target ObjectIdentity
		record                        damageRecordPin
	}
	var target Profile
	var first snapshot
	id := cmd.Candidate.Identity.OperationID
	check := func() error {
		if err := call.Err(); err != nil {
			return err
		}
		if f.closed || cmd.SHA256() != hash {
			return ErrRecoveryRequired
		}
		fleet, err := f.pinFleet()
		if err != nil {
			return err
		}
		defer fleet.Close()
		routes, err := f.entriesAt(fleet)
		if err != nil {
			return err
		}
		start, ok := routes[source.StartOperationID]
		alias, live := routes[resume.Identity.OperationID]
		if !ok || !live || start.Owner != source.DiskOwnerOperationID || !sameFleetEntry(alias, warmResumeRoute(start, resume)) {
			return ErrRecoveryRequired
		}
		if err = f.refuseRetiredRouteReuse(routes, id); err != nil {
			return err
		}
		held, _, err := f.damageReservationsAt(fleet, routes)
		if err != nil || !held[id] {
			return ErrRecoveryRequired
		}
		ws, err := openPrivateJournalBeneath(fleet, start.Owner)
		if err != nil {
			return err
		}
		defer ws.Close()
		if !sameColdDirectory(int(m.lock.Fd()), int(ws.Fd())) {
			return ErrRecoveryRequired
		}
		j, err := openCheckpointJournalIn(int(ws.Fd()), m.p.Workspace)
		if err != nil {
			return err
		}
		defer j.Close()
		if !j.exists() {
			return ErrRecoveryRequired
		}
		g, err := readCheckpointDamageProjectionIn(call, j, m.p, resume)
		if err != nil {
			return err
		}
		claim := g.damageClaim
		if claim == nil || claim.Command.SHA256() != hash || len(g.damageFenced) != 1 || g.damageFenced[resume.Identity.OperationID].SHA256() != cmd.Candidate.FenceSHA256 {
			return ErrRecoveryRequired
		}
		latest, err := currentSuspendedCapture(g)
		if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
			return ErrRecoveryRequired
		}
		if _, err = checkpointDamageFenceAdmissible(m.p, resume, g); err != nil {
			return err
		}
		dest, err := openPrivateJournalBeneath(fleet, id)
		if err != nil {
			return err
		}
		defer dest.Close()
		var now snapshot
		for file, obj := range map[*os.File]*ObjectIdentity{fleet: &now.fleet, ws: &now.owner, j.dir: &now.journal, dest: &now.target} {
			*obj, _, err = ownershipObjectFD(int(file.Fd()))
			if err != nil {
				return err
			}
		}
		_, now.record, err = readDamageRecord(j.dir, resume.Identity.OperationID+damageClaimSuffix)
		if err != nil || now.record.SHA256 != snapshotHash(*claim) || sameJournalEntry(fleet, start.Owner, ws) != nil || sameJournalEntry(ws, checkpointJournalName, j.dir) != nil || sameJournalEntry(fleet, id, dest) != nil {
			return ErrRecoveryRequired
		}
		liveFleet, e := openOwnershipPath(f.dir, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return e
		}
		defer unix.Close(liveFleet)
		if !sameColdDirectory(liveFleet, int(fleet.Fd())) {
			return ErrRecoveryRequired
		}
		if first == (snapshot{}) {
			first = now
			target = f.ownerProfile(claim.Target)
		} else if first != now {
			return ErrRecoveryRequired
		}
		return call.Err()
	}
	if err = f.withDamageFleetLock(check); err != nil {
		return err
	}
	current, err := observe(call, m.p)
	if err != nil {
		return err
	}
	if err = verifyPreparedDamageTarget(call, target, cmd, current, first.record); err != nil {
		return err
	}
	return f.withDamageFleetLock(check)
}
