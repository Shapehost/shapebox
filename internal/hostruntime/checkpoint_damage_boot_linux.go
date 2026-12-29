//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Borrowed from one prepared handoff. Only a duplicate of lock may
// survive the callback. The result remains private until route promotion.
type damageLaunch struct {
	root, lock, journal                *os.File
	jail                               int
	pins                               [2]coldDiskPin
	p                                  Profile
	claim                              damageRecoveryClaim
	compatibility                      checkpoint.Compatibility
	marker, prepared, bound, confirmed damageRecordPin
	records                            map[string]damageRecordPin
	expires                            time.Time
	check                              func(context.Context) error
	verify                             func() error
	witness                            func(damageRecordPin, string, func() error) error
	dirs                               []int
	completed                          bool
}

func (p heldDamageProcess) launchRecord() LaunchedOwnership { return p.session.launched }

func (p heldDamageProcess) Inspect(ctx context.Context) (Evidence, error) {
	return p.session.Inspect(ctx)
}

func (p heldDamageProcess) CheckpointRuntimeIdentity(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	return p.session.CheckpointRuntimeIdentity(ctx)
}

type damageBootChild interface {
	launchRecord() LaunchedOwnership
	stopOwnedProcess() error
	Inspect(context.Context) (Evidence, error)
	CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error)
}
type damageBootStart func(context.Context, func(context.Context) error) (damageBootChild, error)

func (l *damageLaunch) intact(count int) error {
	if !l.marker.valid() || sameJournalEntry(l.root, damageAllocationJournal, l.journal) != nil {
		return ErrRecoveryRequired
	}
	st, err := journalStat(l.journal)
	if err != nil || !journalPrivateDirectory(st) {
		return ErrRecoveryRequired
	}
	if names, e := listJournalAt(l.journal, count+1); e != nil || len(names) != count {
		return ErrRecoveryRequired
	}
	if _, pin, e := readDamageRecord(l.journal, "launch.json"); e != nil || pin != l.marker {
		return ErrRecoveryRequired
	}
	// Both live handoff and replay must derive paths from the journal layout.
	// Use decoded records only for pin comparisons.
	names := [...]string{
		"intent.json", "directories.json",
		checkpoint.RootFileName + ".create.json", checkpoint.RootFileName + ".created.json",
		checkpoint.DataFileName + ".create.json", checkpoint.DataFileName + ".created.json",
	}
	if len(l.records) != len(names) {
		return ErrRecoveryRequired
	}
	if _, pin, e := readDamageRecord(l.journal, "prepared.json"); e != nil || pin != l.prepared {
		return ErrRecoveryRequired
	}
	for _, name := range names {
		want, ok := l.records[name]
		if !ok {
			return ErrRecoveryRequired
		}
		if _, pin, e := readDamageRecord(l.journal, name); e != nil || pin != want {
			return ErrRecoveryRequired
		}
	}
	live, e := openOwnershipPath(l.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	defer unix.Close(live)
	if !sameColdDirectory(live, int(l.root.Fd())) {
		return ErrRecoveryRequired
	}
	return nil
}

// Physical admission belongs to the actual launcher. Hash templates
// before requesting a short-lived grant. Check headroom again before boot.
func (f *PersistentFleet) bootPreparedDamage(ctx context.Context, cmd CheckpointDamageRecoveryCommand, trust func() damageGrantTrust, request damageGrantRequest) (CheckpointDamageRecoveryResult, error) {
	var result CheckpointDamageRecoveryResult
	if !cmd.Valid() {
		return result, ErrInvalid
	}
	// Once the fleet has held an attempt, a retry is observation only.
	// Never fall through to a fresh grant after a failed observation.
	f.mu.Lock()
	held := f.damageAttempts[cmd.Candidate.Identity.OperationID] != nil
	f.mu.Unlock()
	if held {
		return f.lookupHeldDamage(ctx, cmd)
	}
	handoff := &preparedDamageHandoff{trust: trust, request: request, preflight: validateProfile}
	handoff.use = func(action context.Context, l *damageLaunch) error {
		// Ownership directory plus three records (launched replaces
		// unspawned), completion, history directory and pair, binding and source witness.
		// Include intent, guest request, fallback and terminal stop records.
		const journalInodes = 4 + 1 + 3 + 2 + 4
		if err := persistentAdmission(l.p, 0, persistentBootInodes(l.p, true)+journalInodes); err != nil {
			return err
		}
		var err error
		result, err = f.runDamageBoot(action, l, func(call context.Context, guard func(context.Context) error) (damageBootChild, error) {
			backend, e := startPersistentSessionGuardedBoot(call, l.p, cmd.Candidate.Identity.OperationID, cmd.SHA256(), true, nil, true, guard)
			if backend == nil {
				return nil, e
			}
			// The Linux guarded constructor returns only its own persistentSession.
			session := backend.(*persistentSession)
			return heldDamageProcess{session}, e
		})
		return err
	}
	if err := f.inspectPreparedDamage(ctx, cmd, CurrentCheckpointCompatibility, handoff); err != nil {
		return CheckpointDamageRecoveryResult{}, err
	}
	return result, nil
}

func (f *PersistentFleet) runDamageBoot(action context.Context, l *damageLaunch, start damageBootStart) (out CheckpointDamageRecoveryResult, err error) {
	var zero CheckpointDamageRecoveryResult
	if l == nil || l.completed || start == nil || l.check == nil || l.verify == nil || l.witness == nil || !l.claim.valid() || profileHash(l.p) != profileHash(f.ownerProfile(l.claim.Target)) {
		return zero, ErrRecoveryRequired
	}
	if err = l.check(action); err != nil {
		return zero, err
	}
	cmd := l.claim.Command
	// Freeze the route before starting. Command fields may alias the caller.
	route, err := json.Marshal(cmd)
	if err != nil {
		return zero, err
	}
	hash := cmd.SHA256()
	id := cmd.Candidate.Identity.OperationID
	owner := cmd.Candidate.Fence.Command.Resume().Manifest.Source.DiskOwnerOperationID
	attempt, err := f.holdDamageAttempt(action, owner, id, l.root, l.lock)
	if err != nil {
		return zero, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, attempt.fence())
			out = zero
		}
	}()
	if err = action.Err(); err != nil {
		return zero, err
	}
	started := time.Now().UTC()
	var proof *damageSpawnCheck
	child, err := start(action, func(call context.Context) error {
		current, _ := call.Value(damageSpawnKey{}).(*damageSpawnCheck)
		if current == nil || current.committed || proof != nil && proof != current {
			return ErrRecoveryRequired
		}
		if err := l.check(call); err != nil {
			return err
		}
		proof = current
		return nil
	})
	// Even a failed constructor can return a child whose termination has
	// not been established. Give it to the fleet before inspecting the error.
	attempt.child = child
	if err != nil {
		return zero, err
	}
	if child == nil || proof == nil || !proof.committed {
		return zero, ErrRecoveryRequired
	}
	evidence, err := child.Inspect(action)
	if err != nil {
		return zero, err
	}
	runtimeID, err := child.CheckpointRuntimeIdentity(action)
	if err != nil {
		return zero, err
	}
	if runtimeID.CgroupDevice != proof.owner.Cgroup.Device || runtimeID.CgroupInode != proof.owner.Cgroup.Inode {
		return zero, ErrRecoveryRequired
	}
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: id, CommandSHA256: cmd.SHA256(), ProfileSHA256: profileHash(l.p), RuntimeProfile: cloneRuntimeProfile(l.p.RuntimeProfile), RuntimeProfileSHA256: l.p.RuntimeProfileSHA256, NetworkMode: persistentNetworkMode(l.p), State: "running", StartedAt: started, GuestBootID: evidence.GuestBootID, Evidence: evidence}
	// The block probe has now modified the disks. Do not replay a pre-boot
	// seal check as a condition of recording the observed runtime.
	if err = l.intact(8); err != nil {
		return zero, err
	}
	original := child.launchRecord()
	if original.Validate(proof.owner) != nil || original.LaunchedAt.Before(started) {
		return zero, ErrRecoveryRequired
	}
	launched, err := proof.launchedRecord(l.root, runtimeID, original)
	if err != nil {
		return zero, err
	}
	if err = recoveryAdmissionFence(l.p); err != nil {
		return zero, err
	}
	if err = l.verify(); err != nil {
		return zero, err
	}
	completed, err := receiptCompletionTime(action, l.expires)
	if err != nil {
		return zero, err
	}
	out = CheckpointDamageRecoveryResult{Version: 1, Command: cmd, Status: status, Runtime: runtimeID, CurrentCompatibility: l.compatibility, CompletedAt: completed, ProcessStateLost: true}
	if original.LaunchedAt.After(completed) || !f.damageResultMatchesClaim(out, l.claim) {
		return zero, ErrRecoveryRequired
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return zero, err
	}
	var stamp unix.Stat_t
	if err = writeExclusivePinnedAt(l.journal, "completed.json", out, &stamp); err != nil {
		return zero, err
	}
	if err = l.intact(9); err != nil {
		return zero, err
	}
	if _, pin, e := readDamageRecord(l.journal, "completed.json"); e != nil || pin != damagePin(stamp, raw) {
		return zero, ErrRecoveryRequired
	}
	if again, e := proof.launchedRecord(l.root, runtimeID, original); e != nil || again != launched {
		return zero, ErrRecoveryRequired
	}
	if err = l.bindStartup(out, proof, original, launched, damagePin(stamp, raw)); err != nil {
		return zero, err
	}
	if !l.confirmed.valid() || hash == "" || cmd.SHA256() != hash {
		return zero, ErrRecoveryRequired
	}
	attempt.child = &confirmedDamageChild{damageBootChild: child, witness: l.confirmed, command: hash, route: string(route)}
	l.completed = true
	return out, nil
}

// The launched record is the only new ownership entry. Check the two
// surviving pre-spawn records by identity, not just by their contents.
func (s *damageSpawnCheck) launchedRecord(root *os.File, r checkpoint.RuntimeIdentity, original LaunchedOwnership) (damageRecordPin, error) {
	var zero damageRecordPin
	dir, err := openPrivateJournalBeneath(root, "persistent-ownership")
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if obj, _, e := ownershipObjectFD(int(dir.Fd())); e != nil || obj != s.ownershipDir {
		return zero, ErrRecoveryRequired
	}
	id := s.owner.OperationID
	if names, e := listJournalAt(dir, 4); e != nil || len(names) != 3 {
		return zero, ErrRecoveryRequired
	}
	for suffix, want := range map[string]damageRecordPin{".prepared.json": s.prepared, ".containment.json": s.containment} {
		if _, pin, e := readDamageRecord(dir, id+suffix); e != nil || pin != want {
			return zero, ErrRecoveryRequired
		}
	}
	var launched LaunchedOwnership
	if err = ownershipRead(dir, id+".launched.json", &launched); err != nil {
		return zero, err
	}
	if snapshotHash(launched) != snapshotHash(original) || launched.Validate(s.owner) != nil || launched.Process.PID != r.PID || launched.Process.StartTicks != r.StartTicks {
		return zero, ErrRecoveryRequired
	}
	_, pin, err := readDamageRecord(dir, id+".launched.json")
	if err != nil || pin.SHA256 != snapshotHash(launched) || sameJournalEntry(root, "persistent-ownership", dir) != nil {
		return zero, ErrRecoveryRequired
	}
	return pin, nil
}
