package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
)

func verifyCheckpointColdStopped(ctx context.Context, sourceWorkspace string, r CheckpointColdRecoveryResult) error {
	if !r.ValidFor(r.Command) {
		return ErrInvalid
	}
	target := filepath.Join(filepath.Dir(sourceWorkspace), r.Command.Identity.OperationID)
	if e := trusted(target, true); e != nil {
		return e
	}
	var completed CheckpointColdRecoveryResult
	raw, e := readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-recovery", "completed.json"))
	if e != nil || decode(raw, &completed) != nil || snapshotHash(completed) != snapshotHash(r) {
		return ErrRecoveryRequired
	}
	var stopped PersistentStatus
	if e = execRead(filepath.Join(target, "persistent", r.Command.Identity.OperationID+".stopped.json"), &stopped); e != nil {
		return e
	}
	if !stopped.ValidObservation() || stopped.State != "stopped" || stopped.StoppedAt == nil || !stopped.Evidence.CleanupVerified {
		return ErrRecoveryRequired
	}
	candidate := stopped
	candidate.State = "running"
	candidate.StoppedAt = nil
	candidate.Shutdown = nil
	candidate.Evidence.CleanupVerified = false
	if !reflect.DeepEqual(candidate, r.Status) {
		return ErrRecoveryRequired
	}
	if e = persistentDeleteResourcesAbsent(r.Command.Identity.OperationID); e != nil {
		return e
	}
	return ctx.Err()
}

// VerifyDeletedCheckpointColdHistory accounts only this new disk owner. It
// cannot substitute for collection of the separately retained source checkpoint.
func VerifyDeletedCheckpointColdHistory(ctx context.Context, workspace string) error {
	if _, e := os.Lstat(filepath.Join(workspace, "checkpoint-cold-disposal", "receipt.json")); e == nil {
		_, e = VerifyDisposedCheckpointColdHistory(ctx, workspace)
		return e
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := trusted(workspace, true); e != nil {
		return e
	}
	dir := filepath.Join(workspace, "checkpoint-cold-recovery")
	if e := checkpointCleanupInventory(workspace, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
		return e
	}
	var c CheckpointColdRecoveryCommand
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	if e != nil || decode(raw, &c) != nil || !c.Valid() || filepath.Base(workspace) != c.Identity.OperationID {
		return ErrRecoveryRequired
	}
	var r CheckpointColdRecoveryResult
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "completed.json"))
	if e != nil || decode(raw, &r) != nil || !r.ValidFor(c) {
		return ErrRecoveryRequired
	}
	if e = verifyColdPreparedMetadata(workspace, c, r.Status.ProfileSHA256); e != nil {
		return e
	}
	m := c.Abort.Command.Resume.Manifest
	// Reuse the exact stopped-vs-started comparison without inventing a warm exit.
	source := filepath.Join(filepath.Dir(workspace), m.Source.DiskOwnerOperationID)
	if e = verifyCheckpointColdStopped(ctx, source, r); e != nil {
		return e
	}
	g, e := readCheckpointProjectionBound(ctx, source, m.Source.ProfileSHA256, m.Resources)
	if e != nil {
		return e
	}
	id := c.Abort.Command.Resume.Identity.OperationID
	if g.coldClaims[id].SHA256() != c.SHA256() || snapshotHash(g.coldCompleted[id]) != snapshotHash(r) {
		return ErrRecoveryRequired
	}
	if _, err := os.Lstat(filepath.Join(workspace, "checkpoint-deletions")); err == nil {
		h, err := VerifyCollectedCheckpointHistory(ctx, workspace)
		if err != nil {
			return err
		}
		if h.Operations[c.Identity.OperationID].CommandSHA256 != c.SHA256() {
			return ErrRecoveryRequired
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	lineage, err := readRestartLineage(workspace)
	if err != nil {
		return err
	}
	if len(lineage.Records) > 0 {
		for _, p := range lineage.Records {
			if p.Record.Spec.ColdOrigin == nil || p.Record.Spec.ColdOrigin.ColdResultSHA256 != snapshotHash(r) {
				return ErrRecoveryRequired
			}
		}
		return VerifyDeletedRestartHistory(ctx, workspace)
	}
	var deleted DeleteReceipt
	if e = execRead(filepath.Join(workspace, "persistent-deletions", c.Identity.OperationID+".receipt.json"), &deleted); e != nil {
		return e
	}
	if !deleted.Valid() || deleted.OriginalOperationID != c.Identity.OperationID || deleted.CommandSHA256 != c.SHA256() || deleted.ProfileSHA256 != r.Status.ProfileSHA256 {
		return ErrRecoveryRequired
	}
	if _, e = os.Lstat(filepath.Join(workspace, "persistent-disks", c.Identity.OperationID)); !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

// Once a launch marker or containment record establishes an attempt,
// missing ownership evidence must keep that attempt unresolved.
func coldOwnershipReadError(err error) error {
	if os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	return err
}

func verifyColdPreparedMetadata(workspace string, c CheckpointColdRecoveryCommand, profile string) error {
	if _, err := os.Lstat(filepath.Join(workspace, "persistent-ownership", c.Identity.OperationID+".containment.json")); err == nil {
		prepared, err := readPersistentPrepared(workspace, c.Identity.OperationID)
		if err != nil {
			return coldOwnershipReadError(err)
		}
		if prepared.ProfileSHA256 != profile || prepared.CommandSHA256 != c.SHA256() {
			return ErrRecoveryRequired
		}
		if _, err = readPersistentContainment(workspace, prepared); err != nil {
			return coldOwnershipReadError(err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	dir := filepath.Join(workspace, "checkpoint-cold-recovery")
	var prepared, launch checkpointColdPrepared
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "prepared.json"))
	if e != nil || decode(raw, &prepared) != nil {
		return ErrRecoveryRequired
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "launch.json"))
	if e != nil || decode(raw, &launch) != nil || prepared != launch || prepared.Version != 1 || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != profile {
		return ErrRecoveryRequired
	}
	m := c.Abort.Command.Resume.Manifest
	if prepared.Disks.Root.SHA256 != m.Artifacts.Root.SHA256 || prepared.Disks.Root.Bytes != m.Artifacts.Root.Bytes || prepared.Disks.Data.SHA256 != m.Artifacts.Data.SHA256 || prepared.Disks.Data.Bytes != m.Artifacts.Data.Bytes || prepared.Disks.Root.Inode == 0 || prepared.Disks.Data.Inode == 0 || prepared.Disks.Root.Device == 0 || prepared.Disks.Data.Device == 0 || (prepared.Disks.Root.Device == prepared.Disks.Data.Device && prepared.Disks.Root.Inode == prepared.Disks.Data.Inode) {
		return ErrRecoveryRequired
	}
	if _, err := os.Lstat(filepath.Join(dir, "directories.json")); err == nil {
		plan, err := readColdAllocationMetadata(workspace, c, profile)
		if err != nil || len(plan.Files) != 2 {
			return ErrRecoveryRequired
		}
		for i, f := range plan.Files {
			seal := prepared.Disks.Root
			if i == 1 {
				seal = prepared.Disks.Data
			}
			if seal.Device != f.Object.Device || seal.Inode != f.Object.Inode || seal.SHA256 != f.Artifact.SHA256 || seal.Bytes != f.Artifact.Bytes {
				return ErrRecoveryRequired
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}
