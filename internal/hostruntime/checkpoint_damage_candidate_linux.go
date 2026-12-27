//go:build linux

package hostruntime

import (
	"context"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// VerifyCheckpointDamageCandidate compares a candidate with this owner's
// durable receipt under the fleet activity and lifecycle lock. Never return
// descriptors or reusable authority to the caller.
func (f *PersistentFleet) VerifyCheckpointDamageCandidate(ctx context.Context, c CheckpointDamageCandidate) error {
	return f.verifyDamageCandidate(ctx, c, CurrentCheckpointCompatibility, nil)
}

// A consumer must finish before the lifecycle lock and pins are released.
// Public verification never supplies a consumer.
type pinnedDamagePairConsumer func(context.Context, int, [2]coldDiskPin) error

func (f *PersistentFleet) verifyDamageCandidate(ctx context.Context, c CheckpointDamageCandidate, observe func(context.Context, Profile) (checkpoint.Compatibility, error), use pinnedDamagePairConsumer) error {
	if !c.Valid() {
		return ErrInvalid
	}
	resume := c.Fence.Command.Resume()
	m, done, call, err := f.checkpointDamageProbeManager(ctx, resume)
	if err != nil {
		return err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if profileHash(m.p) != resume.ProfileSHA256 || (m.session != nil && m.active.OperationID != resume.Manifest.Source.StartOperationID) {
		return ErrRecoveryRequired
	}
	if err = m.checkpointAbortLock(call); err != nil {
		return err
	}
	g, err := readCheckpointDamageProjection(call, m.p, resume)
	if err != nil {
		return err
	}
	stored, ok := g.damageFenced[resume.Identity.OperationID]
	if !ok || len(g.damageFenced) != 1 || stored.SHA256() != c.FenceSHA256 {
		return ErrRecoveryRequired
	}
	latest, err := currentSuspendedCapture(g)
	if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
		return ErrRecoveryRequired
	}
	suspended, err := checkpointDamageFenceAdmissible(m.p, resume, g)
	if err != nil {
		return err
	}
	current, err := observe(call, m.p)
	if err != nil {
		return err
	}
	if !ColdCompatibilityMatches(resume.Manifest.Compatibility, current) {
		return ErrRecoveryRequired
	}
	fresh, err := diagnoseCheckpointDamage(call, m.p, resume.Manifest, checkpoint.DamageTriggerResumePreclaim)
	if err != nil {
		return err
	}
	if !checkpoint.DamageSourceExitMatches(fresh, resume.Manifest, suspended.SourceExit) || !checkpoint.SameDamageObservations(fresh, stored.Diagnosis) {
		return ErrRecoveryRequired
	}
	return verifyDamageCandidatePair(call, m.p, c, use)
}

// Never combine disks from different pairs or substitute another source
// when the selected one has changed. Rehash both even after a cached probe.
func verifyDamageCandidatePair(ctx context.Context, p Profile, c CheckpointDamageCandidate, use pinnedDamagePairConsumer) error {
	m := c.Fence.Command.Resume().Manifest
	var expected [2]ObjectIdentity
	var gids [2]uint32
	var uid uint32
	var jail ObjectIdentity
	open := func() (int, error) {
		root, err := openOwnershipPath(filepath.Join(p.Workspace, "checkpoint-artifacts"), unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return -1, err
		}
		defer unix.Close(root)
		return deleteOpen(root, m.CheckpointID)
	}
	switch c.Source {
	case checkpoint.DamageSourceOwnerDisks:
		prepared, err := readPersistentPrepared(p.Workspace, m.Source.StartOperationID)
		if err != nil {
			return err
		}
		if prepared.CommandSHA256 != m.Source.StartCommandSHA256 || prepared.BootID != m.Compatibility.HostBootID ||
			prepared.ProfileSHA256 != profileHash(p) || prepared.RuntimeUID != p.UID || prepared.RuntimeGID != p.GID ||
			prepared.RootSize != m.Artifacts.Root.Bytes || prepared.DataSize != m.Artifacts.Data.Bytes {
			return ErrRecoveryRequired
		}
		uid = p.UID
		gids = [2]uint32{p.GID, p.GID}
		expected = [2]ObjectIdentity{prepared.RootDisk, prepared.DataDisk}
		jail = prepared.Jail
		open = func() (int, error) { return openRetainedJail(p.Workspace, m.Source.StartOperationID) }
	case checkpoint.DamageSourceCheckpointDisks:
		for i := range expected {
			o := c.Fence.Diagnosis.Objects[i].Observed
			if o == nil {
				return ErrRecoveryRequired
			}
			expected[i] = ObjectIdentity{Device: o.Device, Inode: o.Inode}
			gids[i] = o.GID
		}
	default:
		return ErrRecoveryRequired
	}
	dir, err := open()
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	obj, _, err := ownershipObjectFD(dir)
	if err != nil || c.Source == checkpoint.DamageSourceOwnerDisks && obj != jail {
		return ErrRecoveryRequired
	}
	var pins [2]coldDiskPin
	for i, a := range []checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data} {
		pins[i], err = pinColdDisk(ctx, dir, checkpoint.DamageObjectNames[i], a, uid, &gids[i], expected[i])
		if err != nil {
			return err
		}
		defer pins[i].file.Close()
	}
	current := func() error {
		live, err := open()
		if err != nil {
			return err
		}
		defer unix.Close(live)
		if !sameColdDirectory(dir, live) || !pins[0].current(live) || !pins[1].current(live) {
			return ErrRecoveryRequired
		}
		return ctx.Err()
	}

	if err = current(); err != nil || use == nil {
		return err
	}
	if err = use(ctx, dir, pins); err != nil {
		return err
	}
	return current()
}
