package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

type coldLaunchDrained struct {
	Version       int                 `json:"version"`
	CommandSHA256 string              `json:"command_sha256"`
	Prepared      PersistentOwnership `json:"prepared"`
	Launched      LaunchedOwnership   `json:"launched"`
	DrainedAt     time.Time           `json:"drained_at"`
}

// A verified launch marker rules out no-launch disposal. Without a prepared
// owner neither recovery path can prove what ran, even if the entire
// ownership directory is absent. The launch must remain unresolved.
func coldLaunchPreparedOwner(workspace, profile string, c CheckpointColdRecoveryCommand) (PersistentOwnership, error) {
	if err := verifyColdPreparedMetadata(workspace, c, profile); err != nil {
		return PersistentOwnership{}, err
	}
	prepared, err := readPersistentPrepared(workspace, c.Identity.OperationID)
	if os.IsNotExist(err) {
		return PersistentOwnership{}, ErrRecoveryRequired
	}
	return prepared, err
}

func coldLaunchOwnership(p Profile, c CheckpointColdRecoveryCommand) (PersistentOwnership, LaunchedOwnership, error) {
	return coldLaunchOwnershipBound(p.Workspace, profileHash(p), c)
}
func coldLaunchOwnershipBound(workspace, profile string, c CheckpointColdRecoveryCommand) (PersistentOwnership, LaunchedOwnership, error) {
	var empty PersistentOwnership
	var launch LaunchedOwnership
	if e := coldLaunchWorkspaceInventory(workspace); e != nil {
		return empty, launch, e
	}
	prepared, e := coldLaunchPreparedOwner(workspace, profile, c)
	if e != nil {
		return empty, launch, e
	}
	launch, e = readPersistentLaunched(workspace, c.Identity.OperationID)
	if e != nil || launch.Validate(prepared) != nil || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != profile {
		return empty, launch, ErrRecoveryRequired
	}
	allocation, e := readColdAllocationMetadata(workspace, c, profile)
	if e != nil || len(allocation.Files) != 2 || allocation.Allocation.Directories[1] != prepared.Work || allocation.Allocation.Directories[5] != prepared.Jail {
		return empty, launch, ErrRecoveryRequired
	}
	for _, file := range allocation.Files {
		if file.Name == "root.ext4" && (file.Object != prepared.RootDisk || file.Artifact.Bytes != prepared.RootSize) {
			return empty, launch, ErrRecoveryRequired
		}
		if file.Name == "data.ext4" && (file.Object != prepared.DataDisk || file.Artifact.Bytes != prepared.DataSize) {
			return empty, launch, ErrRecoveryRequired
		}
	}
	var intent PersistentStatus
	if e = execRead(filepath.Join(workspace, "persistent", c.Identity.OperationID+".intent.json"), &intent); e != nil || intent.State != "starting" || intent.CommandSHA256 != c.SHA256() || intent.ProfileSHA256 != profile || intent.OperationID != c.Identity.OperationID {
		return empty, launch, ErrRecoveryRequired
	}
	// Checked below the pinned workspace (SEC-90 slice 3).
	if !workspaceEntriesAbsent(workspace, "persistent-shutdown", "persistent-restarts", "persistent-deletions", "persistent-checkpoints", "checkpoint-cold-disposal") {
		return empty, launch, ErrRecoveryRequired
	}
	if e = checkpointCleanupInventory(workspace, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
		return empty, launch, e
	}
	if e = checkpointCleanupInventory(workspace, "checkpoint-cold-launch-recovery", map[string]bool{"intent.json": true, "drained.json": true, "plan.json": true, "receipt.json": true}); e != nil {
		return empty, launch, e
	}
	// A durable started receipt is historical evidence only; it is never current
	// liveness or a fabricated stopped result. Bind its unchanged intent fields.
	var started PersistentStatus
	raw, readErr := readCheckpointCleanupFile(filepath.Join(workspace, "persistent", c.Identity.OperationID+".started.json"))
	if readErr == nil {
		if decode(raw, &started) != nil || !started.ValidObservation() || started.State != "running" || started.GuestBootID == c.Abort.Command.Resume.Manifest.Source.GuestBootID || started.Evidence.RuntimeUID != prepared.RuntimeUID {
			return empty, launch, ErrRecoveryRequired
		}
		normalized := started
		normalized.State = "starting"
		normalized.GuestBootID = ""
		normalized.Evidence = Evidence{}
		if snapshotHash(normalized) != snapshotHash(intent) {
			return empty, launch, ErrRecoveryRequired
		}
	} else if !os.IsNotExist(readErr) {
		return empty, launch, readErr
	}
	// Stopped, shutdown, deletion, and unrelated records still refuse recovery.
	if e = checkpointCleanupInventory(workspace, "persistent", map[string]bool{c.Identity.OperationID + ".intent.json": true, c.Identity.OperationID + ".started.json": true}); e != nil {
		return empty, launch, e
	}
	if e = checkpointCleanupInventory(workspace, "persistent-ownership", map[string]bool{c.Identity.OperationID + ".prepared.json": true, c.Identity.OperationID + ".launched.json": true, c.Identity.OperationID + ".containment.json": true}); e != nil {
		return empty, launch, e
	}
	return prepared, launch, nil
}

func (f *PersistentFleet) RecoverCheckpointColdLaunch(ctx context.Context, c CheckpointColdLaunchRecoveryCommand) (CheckpointColdLaunchRecoveryResult, error) {
	return f.recoverCheckpointColdLaunch(ctx, c, validatePersistentRecoveryResources, recoverPersistentResources)
}

// RecoverCheckpointColdLaunchReceipt is RecoverCheckpointColdLaunch with its
// replay marker (CKP-100).
func (f *PersistentFleet) RecoverCheckpointColdLaunchReceipt(ctx context.Context, c CheckpointColdLaunchRecoveryCommand) (ExecutedReceipt[CheckpointColdLaunchRecoveryResult], error) {
	return f.recoverCheckpointColdLaunchReceipt(ctx, c, validatePersistentRecoveryResources, recoverPersistentResources, nil)
}
func (f *PersistentFleet) recoverCheckpointColdLaunch(ctx context.Context, c CheckpointColdLaunchRecoveryCommand, validate, drain persistentRecoveryProof) (CheckpointColdLaunchRecoveryResult, error) {
	out, e := f.recoverCheckpointColdLaunchReceipt(ctx, c, validate, drain, nil)
	return out.Result, e
}
func (f *PersistentFleet) recoverCheckpointColdLaunchReceipt(ctx context.Context, c CheckpointColdLaunchRecoveryCommand, validate, drain persistentRecoveryProof, hook func(string) error) (ExecutedReceipt[CheckpointColdLaunchRecoveryResult], error) {
	var z ExecutedReceipt[CheckpointColdLaunchRecoveryResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.releaseIdle()
	if f.closed || ctx.Err() != nil {
		return z, ErrRecoveryRequired
	}
	source := c.Cold.Abort.Command.Resume.Manifest.Source
	old, entry, e := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if e != nil {
		return z, e
	}
	if f.checkpointActivities[entry.Owner] != nil {
		return z, ErrBusy
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	if e = old.checkpointAbortLock(ctx); e != nil {
		return z, e
	}
	// SEC-90 slice 3: the projection is read below the journal its records
	// are then written below.
	oj, e := openCheckpointJournal(old.p.Workspace)
	if e != nil {
		return z, e
	}
	defer oj.Close()
	g, e := readCheckpointProjectionIn(ctx, oj, old.p)
	if e != nil {
		return z, e
	}
	if snapshotHash(g.aborted[c.Cold.Abort.Command.Resume.Identity.OperationID]) != snapshotHash(c.Cold.Abort) || g.coldClaims[c.Cold.Abort.Command.Resume.Identity.OperationID].SHA256() != c.Cold.SHA256() || len(g.coldDisposals) != 0 || len(g.coldContainedRecoveries) != 0 {
		return z, ErrRecoveryRequired
	}
	id := c.Cold.Identity.OperationID
	if prior, ok := g.coldLaunchRecoveries[id]; ok && prior.SHA256() != c.SHA256() {
		return z, ErrRecoveryRequired
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	target, ok := entries[id]
	if !ok || target.Owner != id || target.CommandSHA256 != c.Cold.SHA256() {
		return z, ErrRecoveryRequired
	}
	p := f.publicationAbortProfile(target)
	m := f.managers[id]
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
	}
	if m == nil || m.lock == nil {
		lock, err := persistentProfileLock(p)
		if err != nil {
			return z, err
		}
		defer lock.Close()
	}
	completed, found, e := readColdResult(p, c.Cold)
	if e != nil {
		return z, e
	}
	if found {
		if len(g.coldLaunchRecoveries) != 0 {
			return z, ErrRecoveryRequired
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		if e = oj.writeColdExact(c.Cold.Abort.Command.Resume.Identity.OperationID+".cold-completed.json", completed); e != nil {
			return z, e
		}
		return z, ErrRecoveryRequired
	}
	if m != nil && (m.session != nil || m.guestExecPending()) {
		return z, ErrBusy
	}
	if len(g.coldCompleted) != 0 {
		return z, ErrRecoveryRequired
	}
	if prior, ok := g.coldLaunchRecovered[id]; ok {
		if !prior.ValidFor(c) {
			return z, ErrRecoveryRequired
		}
		// CKP-100: this helper's own published receipt for the same command.
		return replayedReceipt(prior), verifyColdLaunchRecoveredTarget(old.p.Workspace, prior)
	}
	prepared, launched, e := coldLaunchOwnership(p, c.Cold)
	if e != nil {
		return z, e
	}
	if prepared.BootID != c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID {
		return z, ErrRecoveryRequired
	}
	dir := filepath.Join(p.Workspace, "checkpoint-cold-launch-recovery")
	var proof coldLaunchDrained
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "drained.json"))
	replay := e == nil
	if e != nil && !os.IsNotExist(e) {
		return z, e
	}
	if replay {
		if decode(raw, &proof) != nil || proof.Version != 1 || proof.CommandSHA256 != c.SHA256() || snapshotHash(proof.Prepared) != snapshotHash(prepared) || snapshotHash(proof.Launched) != snapshotHash(launched) || !ownershipTime(proof.DrainedAt) || proof.DrainedAt.Before(c.IssuedAt) {
			return z, ErrRecoveryRequired
		}
		if _, ok := g.coldLaunchRecoveries[id]; !ok {
			return z, ErrRecoveryRequired
		}
		if e = verifyColdLaunchDead(prepared, launched); e != nil {
			return z, e
		}
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return z, e
		}
	} else {
		if e = inspectColdLaunchFiles(p, c, prepared); e != nil {
			return z, e
		}
		if e = validate(ctx, p, prepared, launched); e != nil {
			return z, e
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		if e = oj.writeColdExact(id+".cold-launch-recovery-intent.json", c); e != nil {
			return z, e
		}
		if e = writeColdRecoveryExact(dir, "intent.json", c); e != nil {
			return z, e
		}
		if e = drain(ctx, p, prepared, launched); e != nil {
			return z, e
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		proof = coldLaunchDrained{1, c.SHA256(), prepared, launched, time.Now().UTC()}
		if e = writeColdRecoveryExact(dir, "drained.json", proof); e != nil {
			return z, e
		}
	}
	if e = removeColdLaunchFiles(ctx, p, c, prepared); e != nil {
		return z, e
	}
	if e = persistentDeletedAbsent(p.Workspace, id); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "before_completion_time"); e != nil {
		return z, e
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt; no context check follows the stamp.
	stamped, e := receiptCompletionTime(ctx, time.Time{})
	if e != nil {
		return z, e
	}
	hash, _ := prepared.SHA256()
	r := CheckpointColdLaunchRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), TargetProfileSHA256: profileHash(p), PreparedSHA256: hash, LaunchedSHA256: snapshotHash(launched), HostBootID: prepared.BootID, Helper: prepared.Helper, Process: launched.Process, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: stamped}
	out := freshReceipt(r)
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "receipt.json"))
	if e == nil {
		var prior CheckpointColdLaunchRecoveryResult
		if decode(raw, &prior) != nil || !prior.ValidFor(c) {
			return z, ErrRecoveryRequired
		}
		normalized := prior
		normalized.CompletedAt = r.CompletedAt
		if snapshotHash(normalized) != snapshotHash(r) || prior.CompletedAt.Before(proof.DrainedAt) {
			return z, ErrRecoveryRequired
		}
		// CKP-100: the target receipt of an earlier call for this command
		// is published unchanged, so it is a replay.
		out = replayedReceipt(prior)
	} else if !os.IsNotExist(e) {
		return z, e
	}
	if !out.Result.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if e = receiptHook(hook, "completion_stamped"); e != nil {
		return z, e
	}
	if e = writeColdRecoveryExact(dir, "receipt.json", out.Result); e != nil {
		return z, e
	}
	if e = oj.writeColdExact(id+".cold-launch-recovered.json", out.Result); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "receipt_published"); e != nil {
		return z, e
	}
	return out, nil
}

func verifyColdLaunchRecoveredTarget(sourceWorkspace string, r CheckpointColdLaunchRecoveryResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	target := filepath.Join(filepath.Dir(sourceWorkspace), r.Command.Cold.Identity.OperationID)
	if e := trusted(target, true); e != nil {
		return e
	}
	if e := coldDiskFamilyOnly(target, r.Command.Cold.Identity.OperationID); e != nil {
		return e
	}
	if e := persistentDeletedAbsent(target, r.Command.Cold.Identity.OperationID); e != nil {
		return e
	}
	if e := checkpointCleanupInventory(target, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
		return e
	}
	if e := checkpointCleanupInventory(target, "checkpoint-cold-launch-recovery", map[string]bool{"intent.json": true, "drained.json": true, "plan.json": true, "receipt.json": true}); e != nil {
		return e
	}
	var proof coldLaunchDrained
	raw, e := readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-launch-recovery", "drained.json"))
	if e != nil || decode(raw, &proof) != nil || proof.Version != 1 || proof.CommandSHA256 != r.Command.SHA256() || proof.Prepared.Validate() != nil || proof.Launched.Validate(proof.Prepared) != nil {
		return ErrRecoveryRequired
	}
	prepared, launched, err := coldLaunchOwnershipBound(target, r.TargetProfileSHA256, r.Command.Cold)
	if err != nil || snapshotHash(prepared) != snapshotHash(proof.Prepared) || snapshotHash(launched) != snapshotHash(proof.Launched) {
		return ErrRecoveryRequired
	}
	var fence CheckpointColdLaunchRecoveryCommand
	raw, e = readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-launch-recovery", "intent.json"))
	if e != nil || decode(raw, &fence) != nil || fence.SHA256() != r.Command.SHA256() {
		return ErrRecoveryRequired
	}
	hash, _ := proof.Prepared.SHA256()
	if hash != r.PreparedSHA256 || snapshotHash(proof.Launched) != r.LaunchedSHA256 || proof.Prepared.ProfileSHA256 != r.TargetProfileSHA256 || proof.Prepared.CommandSHA256 != r.ColdCommandSHA256 || proof.Prepared.Helper != r.Helper || proof.Launched.Process != r.Process || proof.Prepared.BootID != r.HostBootID || !ownershipTime(proof.DrainedAt) || proof.DrainedAt.After(r.CompletedAt) {
		return ErrRecoveryRequired
	}
	if e = verifyColdLaunchDead(proof.Prepared, proof.Launched); e != nil {
		return e
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-launch-recovery", "receipt.json"))
	var receipt CheckpointColdLaunchRecoveryResult
	if e != nil || decode(raw, &receipt) != nil || snapshotHash(receipt) != snapshotHash(r) {
		return ErrRecoveryRequired
	}
	return verifyColdLaunchRemovalMetadata(target, r.Command, proof.Prepared)
}
func (f *PersistentFleet) LookupCheckpointColdLaunchRecovery(ctx context.Context, c CheckpointColdLaunchRecoveryCommand) (CheckpointColdLaunchRecoveryResult, bool, error) {
	var z CheckpointColdLaunchRecoveryResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	source := c.Cold.Abort.Command.Resume.Manifest.Source
	workspace := filepath.Join(f.dir, source.DiskOwnerOperationID)
	g, e := readCheckpointProjectionBound(ctx, workspace, source.ProfileSHA256, c.Cold.Abort.Command.Resume.Manifest.Resources)
	if e != nil {
		return z, false, e
	}
	r, ok := g.coldLaunchRecovered[c.Cold.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !r.ValidFor(c) {
		return z, false, ErrRecoveryRequired
	}
	if e = verifyColdLaunchRecoveredTarget(workspace, r); e != nil {
		return z, false, e
	}
	return r, true, nil
}
func VerifyRecoveredCheckpointColdLaunchHistory(ctx context.Context, workspace string) (CheckpointColdLaunchRecoveryResult, error) {
	var z CheckpointColdLaunchRecoveryResult
	if e := trusted(workspace, true); e != nil {
		return z, e
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-launch-recovery", "receipt.json"))
	if e != nil || decode(raw, &z) != nil || !z.ValidFor(z.Command) || filepath.Base(workspace) != z.Command.Cold.Identity.OperationID {
		return z, ErrRecoveryRequired
	}
	source := z.Command.Cold.Abort.Command.Resume.Manifest.Source
	old := filepath.Join(filepath.Dir(workspace), source.DiskOwnerOperationID)
	g, e := readCheckpointProjectionBound(ctx, old, source.ProfileSHA256, z.Command.Cold.Abort.Command.Resume.Manifest.Resources)
	if e != nil {
		return z, e
	}
	if snapshotHash(g.coldLaunchRecovered[z.Command.Cold.Identity.OperationID]) != snapshotHash(z) {
		return z, ErrRecoveryRequired
	}
	if e = verifyColdLaunchRecoveredTarget(old, z); e != nil {
		return z, e
	}
	return z, ctx.Err()
}

func coldLaunchWorkspaceInventory(workspace string) error {
	f, e := os.Open(workspace)
	if e != nil {
		return e
	}
	defer f.Close()
	names, e := f.Readdirnames(7)
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) > 6 {
		return ErrRecoveryRequired
	}
	allowed := map[string]bool{"checkpoint-cold-recovery": true, "checkpoint-cold-launch-recovery": true, "persistent": true, "persistent-ownership": true, "persistent-disks": true}
	for _, n := range names {
		if !allowed[n] {
			return ErrRecoveryRequired
		}
		if e = trusted(filepath.Join(workspace, n), true); e != nil {
			return e
		}
	}
	return nil
}

func writeColdRecoveryExact(dir, name string, value any) error {
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if _, e = checkpointDirectory(filepath.Dir(dir), filepath.Base(dir)); e != nil {
		return e
	}
	existing, e := readCheckpointCleanupFile(filepath.Join(dir, name))
	if e == nil {
		if !bytes.Equal(existing, raw) {
			return ErrRecoveryRequired
		}
		// Replay: readCheckpointCleanupFile fsynced the record and its
		// directory, so the step is durable before it is reported.
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	return writeExclusive(dir, name, value)
}
