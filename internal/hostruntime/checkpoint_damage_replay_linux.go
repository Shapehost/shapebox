//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Constructed only after both publication barriers and final rechecks.
// A new helper cannot reconstruct this capability from historical files.
type confirmedDamageChild struct {
	damageBootChild
	witness damageRecordPin
	command string
	route   string
}

// A manager owns the confirmed process in its existing attempt slot.
// Keep it out of the ordinary manager cache. Fleet close only
// fences the process, without publishing a terminal report or freeing disks.
type damageRuntimeManager struct {
	stop    *damageStopHistory
	child   *confirmedDamageChild
	startup string
}

func (m *damageRuntimeManager) stopOwnedProcess() error {
	return m.child.stopOwnedProcess()
}

// Take responsibility for the exact startup or re-observe that manager.
// This local handoff neither establishes control-plane acceptance nor
// authorizes stop. Never return the backend or a pointer into its evidence.
func (f *PersistentFleet) manageDamageRuntime(ctx context.Context, startup CheckpointDamageRecoveryResult) (PersistentStatus, error) {
	digest := startup.SHA256()
	if digest == "" {
		return PersistentStatus{}, ErrInvalid
	}
	r, err := f.observeHeldDamage(ctx, startup.Status.OperationID, startup.Command.SHA256(), digest, nil)
	if err != nil {
		return PersistentStatus{}, err
	}
	// The pinned status was compared in full with a fresh inspection.
	return r.Status, nil
}

// Re-observe the same held process without a grant, a launch or an ordinary route.
// A failed observation leaves all evidence and ownership with the fleet.
func (f *PersistentFleet) lookupHeldDamage(ctx context.Context, cmd CheckpointDamageRecoveryCommand) (CheckpointDamageRecoveryResult, error) {
	return f.resolveHeldDamage(ctx, cmd.Candidate.Identity.OperationID, cmd.SHA256())
}

// Resolve only a confirmed private route. Never reconstruct a manager or
// acquire execution authority from disk. The source key is immutable even
// during launch. Access the child only after reserving that source.
func (f *PersistentFleet) resolveHeldDamage(ctx context.Context, id, hash string) (CheckpointDamageRecoveryResult, error) {
	return f.observeHeldDamage(ctx, id, hash, "", nil)
}

// An empty startup digest selects read-only command replay. Only a
// separate request bound to the entire result can transfer ownership.
func (f *PersistentFleet) observeHeldDamage(ctx context.Context, id, hash, startup string, stop *damageStopCall) (CheckpointDamageRecoveryResult, error) {
	var zero CheckpointDamageRecoveryResult
	if !operationPattern.MatchString(id) || !digestPattern.MatchString(hash) {
		return zero, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	f.mu.Lock()
	slot := f.damageAttempts[id]
	f.mu.Unlock()
	if slot == nil {
		return zero, ErrRecoveryRequired
	}
	owner := slot.source
	call, done, a, m, err := f.beginHeldDamageObservation(ctx, owner, id)
	if err != nil {
		return zero, err
	}
	defer done()
	manager, _ := a.child.(*damageRuntimeManager)
	child, _ := a.child.(*confirmedDamageChild)
	if manager != nil {
		if manager.startup == "" || startup != "" && manager.startup != startup {
			return zero, ErrRecoveryRequired
		}
		child = manager.child
	}
	if stop != nil && manager == nil {
		return zero, ErrRecoveryRequired
	}
	if manager != nil && manager.stop != nil && (stop == nil || !manager.stop.complete || manager.stop.id != stop.id) {
		return zero, ErrRecoveryRequired
	}
	var cmd CheckpointDamageRecoveryCommand
	if a != slot || child == nil || child.command != hash || !child.witness.valid() ||
		decode([]byte(child.route), &cmd) != nil || cmd.SHA256() != hash || cmd.Candidate.Identity.OperationID != id ||
		cmd.Candidate.Fence.Command.Resume().Manifest.Source.DiskOwnerOperationID != owner {
		return zero, ErrRecoveryRequired
	}
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.closed || m.session != nil && (m.active.State != "suspended" || m.active.OperationID != cmd.Candidate.Fence.Command.Resume().Manifest.Source.StartOperationID || m.lock == nil) {
			return zero, ErrRecoveryRequired
		}
	}
	fleet, err := f.pinFleet()
	if err != nil {
		return zero, err
	}
	defer fleet.Close()
	ws, err := openPrivateJournalBeneath(fleet, owner)
	if err != nil {
		return zero, err
	}
	defer ws.Close()
	var lock *os.File
	if m != nil {
		lock = m.lock
	}
	if lock == nil {
		lock, err = persistentProfileLockAt(ws, f.p)
		if err != nil {
			return zero, err
		}
		defer lock.Close()
	}
	var result CheckpointDamageRecoveryResult
	guard := func() error {
		if f.closed || f.ctx.Err() != nil || f.managers[owner] != m || f.managers[id] != nil || f.damageAttempts[id] != a || f.checkpointActivities[id] != nil || !damageLockHeld(lock) || !damageLockHeld(a.lock) || !sameColdDirectory(int(ws.Fd()), int(lock.Fd())) {
			return ErrRecoveryRequired
		}
		if m != nil && profileHash(m.p) != cmd.Candidate.Fence.Command.Resume().ProfileSHA256 {
			return ErrRecoveryRequired
		}
		return nil
	}
	check := func(ctx context.Context, finish func() error) error {
		var history *damageStopHistory
		if manager != nil {
			history = manager.stop
		}
		return f.checkHeldDamageAt(ctx, fleet, ws, a.lock, child, cmd, &result, guard, finish, history)
	}
	if err = check(call, nil); err != nil {
		return zero, err
	}
	digest := result.SHA256()
	if digest == "" || startup != "" && digest != startup || manager != nil && digest != manager.startup {
		return zero, ErrRecoveryRequired
	}
	shutdown := func() error {
		return manager.shutdownHeldDamage(call, a.lock, result, stop, func(ctx context.Context) error {
			if err := check(ctx, nil); err != nil {
				return err
			}
			if result.SHA256() != digest || a.child != manager || manager.child != child {
				return ErrRecoveryRequired
			}
			return nil
		})
	}
	if manager != nil && manager.stop != nil {
		return zero, shutdown()
	}
	evidence, err := child.Inspect(call)
	if err != nil {
		return zero, err
	}
	runtimeID, err := child.CheckpointRuntimeIdentity(call)
	if err != nil {
		return zero, err
	}
	current := result.Status
	current.Evidence = evidence
	if runtimeID != result.Runtime || !result.MatchesRuntimeObservation(current) || snapshotHash(current) != snapshotHash(result.Status) {
		return zero, ErrRecoveryRequired
	}
	// The final scan runs under the fleet mutex after the last live
	// identity check. Commit only after every pin has been rechecked.
	err = check(call, func() error {
		if result.SHA256() != digest || cmd.SHA256() != hash || f.checkpointActivities[owner] == nil {
			return ErrRecoveryRequired
		}
		if manager != nil {
			if a.child != manager || manager.child != child || manager.startup != digest {
				return ErrRecoveryRequired
			}
			return nil
		}
		if a.child != child {
			return ErrRecoveryRequired
		}
		if startup != "" {
			if err := call.Err(); err != nil {
				return err
			}
			a.child = &damageRuntimeManager{child: child, startup: digest}
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	if stop != nil {
		return zero, shutdown()
	}
	return result, nil
}

// Keep both lifecycle locks and the source activity. Release the fleet
// mutex for store operations so shutdown can cancel a blocked reader.
// The staged exception is restricted to this exact verified target.
func (f *PersistentFleet) checkHeldDamageAt(ctx context.Context, fleet, ws, root *os.File, child *confirmedDamageChild, cmd CheckpointDamageRecoveryCommand, out *CheckpointDamageRecoveryResult, guard, finish func() error, history *damageStopHistory) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	resume := cmd.Candidate.Fence.Command.Resume()
	source := resume.Manifest.Source
	id := cmd.Candidate.Identity.OperationID
	raw, pin, err := readDamageRecord(ws, damageWitnessName)
	var witness damageSourceWitness
	if err != nil || pin != child.witness || decode(raw, &witness) != nil || snapshotHash(witness) != pin.SHA256 || witness.Version != 1 || witness.CommandSHA256 != child.command || child.command != cmd.SHA256() {
		return ErrRecoveryRequired
	}
	j, err := openCheckpointJournalIn(int(ws.Fd()), ws.Name())
	if err != nil {
		return err
	}
	defer j.Close()
	if !j.exists() {
		return ErrRecoveryRequired
	}
	for file, want := range map[*os.File]ObjectIdentity{fleet: witness.Fleet, ws: witness.Source, j.dir: witness.Journal, root: witness.Target} {
		if got, _, e := ownershipObjectFD(int(file.Fd())); e != nil || got != want {
			return ErrRecoveryRequired
		}
	}
	claimName := resume.Identity.OperationID + damageClaimSuffix
	raw, pin, err = readDamageRecord(j.dir, claimName)
	var claim damageRecoveryClaim
	if err != nil || pin != witness.Claim || decode(raw, &claim) != nil || snapshotHash(claim) != pin.SHA256 || !claim.valid() || claim.Command.SHA256() != child.command {
		return ErrRecoveryRequired
	}
	verify := func() error { return f.readHeldDamageTarget(root, claim, witness, child.launchRecord(), out, history) }
	var p Profile
	scan := func(g *checkpointProjection) error {
		return f.withDamageFleetLock(func() error {
			if err := guard(); err != nil {
				return err
			}
			routes, err := f.entriesAt(fleet, &damageFleetStage{id, root, verify})
			if err != nil {
				return err
			}
			start, ok := routes[source.StartOperationID]
			alias, live := routes[resume.Identity.OperationID]
			if !ok || start.Owner != source.DiskOwnerOperationID || start.CommandSHA256 != source.StartCommandSHA256 || !live || !sameFleetEntry(alias, warmResumeRoute(start, resume)) {
				return ErrRecoveryRequired
			}
			if err = f.refuseRetiredRouteReuse(routes, id); err != nil {
				return err
			}
			held, _, err := f.damageReservationsAt(fleet, routes)
			if err != nil || !held[id] {
				return ErrRecoveryRequired
			}
			p = f.ownerProfile(start)
			if profileHash(p) != resume.ProfileSHA256 || recoveryAdmissionFence(p) != nil || recoveryAdmissionFence(f.ownerProfile(claim.Target)) != nil {
				return ErrRecoveryRequired
			}
			if g != nil {
				for _, v := range routes {
					if v.Owner == start.Owner && v.OperationID != resume.Identity.OperationID && checkpointRoutePending(v, *g) {
						return ErrRecoveryRequired
					}
				}
				liveFleet, err := f.pinFleet()
				if err != nil {
					return err
				}
				defer liveFleet.Close()
				if !sameColdDirectory(int(liveFleet.Fd()), int(fleet.Fd())) || sameJournalEntry(fleet, source.DiskOwnerOperationID, ws) != nil || sameJournalEntry(ws, checkpointJournalName, j.dir) != nil || sameJournalEntry(fleet, id, root) != nil || checkDamageWitness(ws, child.witness) != nil {
					return ErrRecoveryRequired
				}
				if _, got, e := readDamageRecord(j.dir, claimName); e != nil || got != pin {
					return ErrRecoveryRequired
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if finish != nil {
					return finish()
				}
			}
			return nil
		})
	}
	if err = scan(nil); err != nil {
		return err
	}
	g, err := readCheckpointDamageProjectionIn(ctx, j, p, resume)
	if err != nil {
		return err
	}
	if g.damageClaim == nil || snapshotHash(*g.damageClaim) != pin.SHA256 || len(g.damageFenced) != 1 || g.damageFenced[resume.Identity.OperationID].SHA256() != cmd.Candidate.FenceSHA256 {
		return ErrRecoveryRequired
	}
	latest, err := currentSuspendedCapture(g)
	if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
		return ErrRecoveryRequired
	}
	suspended, err := checkpointDamageFenceAdmissible(p, resume, g)
	if err != nil {
		return err
	}
	store, err := checkpoint.OpenReader(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return err
	}
	defer store.Close()
	if err = verifyReservedDamageSource(ctx, store, cmd, suspended.SourceExit); err != nil {
		return err
	}
	// A store wait can outlast the first process observation. Probe outside
	// the fleet mutex and validate all target files again in the final scan.
	if finish != nil {
		runtimeID, e := child.CheckpointRuntimeIdentity(ctx)
		if e != nil {
			return e
		}
		if runtimeID != out.Runtime {
			return ErrRecoveryRequired
		}
	}
	return scan(&g)

}

// Start at the original successful witness pin and follow the binding
// to the exact files. No descriptor borrowed during launch is reused.
func (f *PersistentFleet) readHeldDamageTarget(root *os.File, claim damageRecoveryClaim, w damageSourceWitness, launched LaunchedOwnership, out *CheckpointDamageRecoveryResult, history *damageStopHistory) error {
	p := f.ownerProfile(claim.Target)
	id := claim.Target.OperationID
	j, err := openPrivateJournalBeneath(root, damageAllocationJournal)
	if err != nil {
		return err
	}
	defer j.Close()
	read := func(name string, want damageRecordPin, dst any) bool {
		raw, pin, e := readDamageRecord(j, name)
		return e == nil && want.valid() && pin == want && decode(raw, dst) == nil && snapshotHash(dst) == pin.SHA256
	}
	var b damageStartupBinding
	var r CheckpointDamageRecoveryResult
	var prepared damagePrepared
	var allocation checkpointColdDirectoryAllocation
	if !read("bound.json", w.Binding, &b) || b.Workspace != w.Target || b.ResultSHA256 != w.ResultSHA256 ||
		!read("completed.json", b.Completed, &r) || !f.damageResultMatchesClaim(r, claim) ||
		!read("prepared.json", b.Prepared, &prepared) || prepared.Version != 2 || prepared.Claim != w.Claim || prepared.CommandSHA256 != w.CommandSHA256 || prepared.ProfileSHA256 != profileHash(p) || prepared.BootID != r.CurrentCompatibility.HostBootID ||
		!read("directories.json", prepared.Records["directories.json"], &allocation) || allocation.Version != 1 || allocation.CommandSHA256 != w.CommandSHA256 || allocation.ProfileSHA256 != prepared.ProfileSHA256 {
		return ErrRecoveryRequired
	}
	owner, err := readPersistentPrepared(p.Workspace, id)
	if err != nil || snapshotHash(owner) != b.Owner.SHA256 || owner.CommandSHA256 != w.CommandSHA256 || owner.ProfileSHA256 != prepared.ProfileSHA256 || owner.BootID != prepared.BootID || owner.Cgroup.Device != r.Runtime.CgroupDevice || owner.Cgroup.Inode != r.Runtime.CgroupInode {
		return ErrRecoveryRequired
	}
	containment, err := readPersistentContainment(p.Workspace, owner)
	if err != nil || !containment.ValidFor(owner) || snapshotHash(containment) != b.Containment.SHA256 {
		return ErrRecoveryRequired
	}
	proof := &damageSpawnCheck{owner: owner, ownershipDir: b.Ownership, prepared: b.Owner, containment: b.Containment}
	l := damageLaunch{root: root, journal: j, p: p, claim: claim, marker: b.Launch, prepared: b.Prepared, records: prepared.Records}
	count := 10
	if history != nil {
		if history.verifyPins(j) != nil {
			return ErrRecoveryRequired
		}
		count += len(history.pins)
	}
	if err = l.verifyBinding(b, r, proof, launched, count); err != nil {
		return err
	}
	walk, err := coldOpenDirectories(p, id)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(walk)
	if len(walk) != len(allocation.Directories)+1 || !sameColdDirectory(walk[0], int(root.Fd())) {
		return ErrRecoveryRequired
	}
	for i, fd := range walk[1:] {
		if got, _, e := ownershipObjectFD(fd); e != nil || got != allocation.Directories[i] {
			return ErrRecoveryRequired
		}
	}
	l.dirs = walk
	for i, seal := range []retainedDiskSeal{prepared.Disks.Root, prepared.Disks.Data} {
		disk, got, e := openRetainedDisk(walk[len(walk)-1], checkpoint.DamageObjectNames[i], p.UID, seal.Bytes)
		if e != nil {
			return ErrRecoveryRequired
		}
		defer disk.Close()
		st, e := journalStat(disk)
		if e != nil || got.Device != seal.Device || got.Inode != seal.Inode || st.Size != seal.Bytes || st.Gid != p.GID || st.Mode&07777 != 0600 {
			return ErrRecoveryRequired
		}
		l.pins[i] = coldDiskPin{file: disk, stat: st, seal: seal}
	}
	if err = l.checkStartedDisks(); err != nil {
		return err
	}
	if history != nil && (history.exited || history.complete) {
		if err = history.verifyDisks(l.pins); err != nil {
			return err
		}
	}
	*out = r
	return nil
}

// LookupDamageStartup returns only a live, already confirmed child.
func (f *PersistentFleet) LookupDamageStartup(ctx context.Context, q DamageStartupRef) (CheckpointDamageRecoveryResult, error) {
	return f.resolveHeldDamage(ctx, q.OperationID, q.CommandSHA256)
}

// ManageDamageStartup binds the existing child to its full startup proof.
func (f *PersistentFleet) ManageDamageStartup(ctx context.Context, r CheckpointDamageRecoveryResult) (PersistentStatus, error) {
	return f.manageDamageRuntime(ctx, r)
}
