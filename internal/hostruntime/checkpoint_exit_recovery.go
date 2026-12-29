package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"time"
)

// checkpointRecoveredExit proves executor drain, never graceful guest shutdown.
type checkpointRecoveredExit struct {
	Version        int                      `json:"version"`
	Cleanup        CheckpointCleanupCommand `json:"cleanup"`
	PreparedSHA256 string                   `json:"prepared_sha256"`
	Exit           checkpoint.ExitProof     `json:"exit"`
}

func (r checkpointRecoveredExit) validFor(result ResumeResult) bool {
	return r.Version == 1 && r.Cleanup.Valid() && r.Cleanup.StartOperationID == result.Runtime.OperationID && r.Cleanup.StartCommandSHA256 == result.Runtime.CommandSHA256 && digestPattern.MatchString(r.PreparedSHA256) && r.Exit.Runtime == result.Runtime && r.Exit.ExitedAt.After(result.CompletedAt) && r.Exit.ReceiptSHA256 == snapshotHash(struct {
		Cleanup, Prepared string
		Runtime           checkpoint.RuntimeIdentity
		At                time.Time
	}{r.Cleanup.SHA256(), r.PreparedSHA256, r.Exit.Runtime, r.Exit.ExitedAt})
}

// Only signed cleanup calls this under manager/workspace locks. It never signals,
// adopts, restarts, or removes retained checkpoint backing.
func (m *PersistentManager) recoverCheckpointExit(ctx context.Context, c CheckpointCleanupCommand, g checkpointProjection, validate, drain persistentRecoveryProof) error {
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	return m.recoverCheckpointExitIn(ctx, j, c, g, validate, drain)
}

// recoverCheckpointExitIn is recoverCheckpointExit with the journal held by
// descriptor (SEC-90 slice 3): its recovery and exit receipts are read and
// written below j, the journal the caller read g from.
func (m *PersistentManager) recoverCheckpointExitIn(ctx context.Context, j *checkpointJournal, c CheckpointCleanupCommand, g checkpointProjection, validate, drain persistentRecoveryProof) error {
	if m.session != nil || m.checkCleanupDirectory(j) != nil || !checkpointCleanupAuthorityMatches(c, profileHash(m.p), g) {
		return ErrRecoveryRequired
	}
	// Interrupted guest shutdown needs its own terminal protocol reconciliation;
	// executor death must never be relabeled as its completion.
	if _, exists := g.stops[c.StartOperationID]; exists {
		return ErrRecoveryRequired
	}
	for _, suffix := range []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"} {
		if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent-shutdown", c.StartOperationID+suffix)); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	result, ok := g.resumed[c.StartOperationID]
	if !ok || !result.ValidFor(result.Command) {
		return ErrRecoveryRequired
	}
	owner := g.owners[result.Command.Manifest.Source.SuspendOperationID]
	identity := result.Command.ResumeIdentity()
	if owner.Resume == nil || *owner.Resume != identity || owner.Runtime == nil || *owner.Runtime != result.Runtime {
		return ErrRecoveryRequired
	}
	for _, o := range g.owners {
		if o.Resume != nil && o.ResumeExit == nil && o.Resume.OperationID != c.StartOperationID {
			return ErrRecoveryRequired
		}
	}
	prepared, err := readPersistentPrepared(m.p.Workspace, c.StartOperationID)
	if err != nil {
		return err
	}
	launched, err := readPersistentLaunched(m.p.Workspace, c.StartOperationID)
	if err != nil {
		return err
	}
	if launched.Validate(prepared) != nil || prepared.CommandSHA256 != c.StartCommandSHA256 || prepared.ProfileSHA256 != c.ProfileSHA256 || prepared.BootID != result.Runtime.HostBootID || launched.Process.PID != result.Runtime.PID || launched.Process.StartTicks != result.Runtime.StartTicks || prepared.Cgroup.Device != result.Runtime.CgroupDevice || prepared.Cgroup.Inode != result.Runtime.CgroupInode {
		return ErrRecoveryRequired
	}
	hash, err := prepared.SHA256()
	if err != nil {
		return err
	}
	if err = validate(ctx, m.p, prepared, launched); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	dir, err := checkpointDirectory(m.p.Workspace, "checkpoint-deletions")
	if err != nil {
		return err
	}
	var intent CheckpointCleanupCommand
	raw, err := readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	if err == nil {
		if decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
			return ErrRecoveryRequired
		}
	} else if os.IsNotExist(err) {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = writeExclusive(dir, "intent.json", c); err != nil {
			return err
		}
	} else {
		return err
	}
	name := c.StartOperationID + ".resume-recovery.json"
	var receipt checkpointRecoveredExit
	raw, err = j.cleanupFile(name)
	if err == nil {
		if decode(raw, &receipt) != nil || !receipt.validFor(result) || receipt.Cleanup.SHA256() != c.SHA256() || receipt.PreparedSHA256 != hash {
			return ErrRecoveryRequired
		}
	} else if os.IsNotExist(err) {
		if owner.ResumeExit != nil {
			return ErrRecoveryRequired
		}
		if err = drain(ctx, m.p, prepared, launched); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		now := time.Now().UTC()
		proof := checkpoint.ExitProof{Runtime: result.Runtime, ExitedAt: now}
		proof.ReceiptSHA256 = snapshotHash(struct {
			Cleanup, Prepared string
			Runtime           checkpoint.RuntimeIdentity
			At                time.Time
		}{c.SHA256(), hash, proof.Runtime, now})
		receipt = checkpointRecoveredExit{1, c, hash, proof}
		if !receipt.validFor(result) {
			return ErrRecoveryRequired
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = j.write(name, receipt); err != nil {
			return err
		}
	} else {
		return err
	}
	if err = drain(ctx, m.p, prepared, launched); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	store, err := m.openOwnedCheckpointStore()
	if err != nil {
		return err
	}
	defer store.Close()
	if owner.ResumeExit != nil && *owner.ResumeExit != receipt.Exit {
		return ErrRecoveryRequired
	}
	if _, err = store.RecordResumeExit(ctx, result.Command.Manifest.CheckpointID, result.Command.ManifestSHA256, identity, receipt.Exit); err != nil {
		return err
	}
	exitName := c.StartOperationID + ".resume-exited.json"
	raw, err = j.read(exitName, true)
	if err == nil {
		var old checkpoint.ExitProof
		if decode(raw, &old) != nil || old != receipt.Exit {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return j.write(exitName, receipt.Exit)
}

func checkpointRecoveryResources(drain bool, manifest checkpoint.Manifest) persistentRecoveryProof {
	return func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		closeBacking, err := pinCheckpointRecoveryBacking(ctx, p, prepared, manifest)
		if err != nil {
			return err
		}
		defer closeBacking()
		if drain {
			return recoverPersistentResources(ctx, p, prepared, launched)
		}
		return validatePersistentRecoveryResources(ctx, p, prepared, launched)
	}
}
