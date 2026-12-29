//go:build linux

package hostruntime

import (
	"context"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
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
type pinnedDamagePairConsumer func(context.Context, int, [2]coldDiskPin, func(context.Context) error) error

// The initial check always requires absence. Only the operation that
// published a claim can supply its exact value for a later recheck.
type verifiedDamagePairConsumer func(context.Context, int, [2]coldDiskPin, func(context.Context, *damageRecoveryClaim) error) error
type damageAuthority func(*damageRecoveryClaim) error

// Fetch only after the long read-only verification. The transport must
// honor cancellation and may not reenter this owner's lifecycle lock.
type damageGrantRequest func(context.Context, string, string) (executiongrant.Grant, error)
type damageGrantTrust struct{ public, node, generation string }

func (f *PersistentFleet) withAuthorizedDamagePair(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error), trust func() damageGrantTrust, request damageGrantRequest,
	use func(context.Context, int, [2]coldDiskPin, damageAuthority) error) error {
	hash := cmd.SHA256()
	if hash == "" || observe == nil || trust == nil || request == nil || use == nil {
		return ErrInvalid
	}
	return f.verifyDamageCandidate(ctx, cmd.Candidate, observe, func(call context.Context, dir int, pins [2]coldDiskPin, current func(context.Context, *damageRecoveryClaim) error) error {
		wait, cancel := context.WithTimeout(call, executiongrant.CheckpointMaxLifetime)
		defer cancel()
		g, err := request(wait, cmd.Candidate.Identity.OperationID, hash)
		if err != nil {
			return err
		}
		if err = wait.Err(); err != nil {
			return err
		}
		verify := func() error {
			live := trust()
			if cmd.SHA256() != hash {
				return ErrRecoveryRequired
			}
			return cmd.VerifyGrant(live.public, live.node, live.generation, g, time.Now().UTC())
		}
		if err = verify(); err != nil {
			return err
		}
		action, stop := context.WithDeadline(call, g.Payload.ExpiresAt)
		defer stop()
		authorized := func(expected *damageRecoveryClaim) error {
			if err := action.Err(); err != nil {
				return err
			}
			if err := current(action, expected); err != nil {
				return err
			}
			if err := verify(); err != nil {
				return err
			}
			return action.Err()
		}
		if err = authorized(nil); err != nil {
			return err
		}

		if err = use(action, dir, pins, authorized); err != nil {
			return err
		}
		return action.Err()
	})
}

func (f *PersistentFleet) verifyDamageCandidate(ctx context.Context, c CheckpointDamageCandidate, observe func(context.Context, Profile) (checkpoint.Compatibility, error), use verifiedDamagePairConsumer) error {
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
	readFence := func(call context.Context, expected *damageRecoveryClaim) (SuspendResult, error) {
		suspended, _, err := m.readDamageFenceLocked(call, resume, c.FenceSHA256, expected)
		return suspended, err
	}
	suspended, err := readFence(call, nil)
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
	if !checkpoint.DamageSourceExitMatches(fresh, resume.Manifest, suspended.SourceExit) || !checkpoint.SameDamageObservations(fresh, c.Fence.Diagnosis) {
		return ErrRecoveryRequired
	}
	if use == nil {
		return verifyDamageCandidatePair(call, m.p, c, nil)
	}
	return verifyDamageCandidatePair(call, m.p, c, func(ctx context.Context, dir int, pins [2]coldDiskPin, live func(context.Context) error) error {
		return use(ctx, dir, pins, func(ctx context.Context, expected *damageRecoveryClaim) error {
			now, err := readFence(ctx, expected)
			if err != nil {
				return err
			}
			if now.SourceExit != suspended.SourceExit {
				return ErrRecoveryRequired
			}
			store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				return err
			}
			defer store.Close()
			if err = store.VerifyDamageSourceExit(checkpoint.ReadOnlyContext(ctx), resume.Manifest, fresh, now.SourceExit); err != nil {
				return err
			}
			return live(ctx)
		})
	})
}

// Both readers hold the owner's activity, manager mutex and lifecycle lock.
// Only the candidate path may recheck an existing claim and it must match.
func (m *PersistentManager) readDamageFenceLocked(call context.Context, resume ResumeCommand, fenceSHA string, expected *damageRecoveryClaim) (SuspendResult, CheckpointDamageFenceResult, error) {
	var zero CheckpointDamageFenceResult
	live, err := openOwnershipPath(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return SuspendResult{}, zero, err
	}
	defer unix.Close(live)
	if !sameColdDirectory(live, int(m.lock.Fd())) || checkDamageWitness(m.lock, damageRecordPin{}) != nil {
		return SuspendResult{}, zero, ErrRecoveryRequired
	}
	g, err := readCheckpointDamageProjection(call, m.p, resume)
	if err != nil {
		return SuspendResult{}, zero, err
	}
	stored, ok := g.damageFenced[resume.Identity.OperationID]
	if (g.damageClaim == nil) != (expected == nil) || expected != nil && snapshotHash(*g.damageClaim) != snapshotHash(*expected) {
		return SuspendResult{}, zero, ErrRecoveryRequired
	}
	if !ok || len(g.damageFenced) != 1 || stored.SHA256() != fenceSHA {
		return SuspendResult{}, zero, ErrRecoveryRequired
	}
	latest, err := currentSuspendedCapture(g)
	if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
		return SuspendResult{}, zero, ErrRecoveryRequired
	}
	suspended, err := checkpointDamageFenceAdmissible(m.p, resume, g)
	if err != nil {
		return SuspendResult{}, zero, err
	}
	return suspended, stored, nil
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
	current := func(ctx context.Context) error {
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

	if err = current(ctx); err != nil || use == nil {
		return err
	}
	if err = use(ctx, dir, pins, current); err != nil {
		return err
	}
	return current(ctx)
}
