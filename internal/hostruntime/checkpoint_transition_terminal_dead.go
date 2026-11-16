package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"path/filepath"
	"time"
)

// executeTransitionDeadLocked is reachable only through a separately authorized
// prepared terminal session. It never accepts the read-only probe as authority.
// The caller holds manager/workspace and helper-session locks for the full call.
func (m *PersistentManager) executeTransitionDeadLocked(ctx context.Context, e TransitionTerminalExecution, validate, drain persistentRecoveryProof) (TransitionTerminalResult, error) {
	var zero TransitionTerminalResult
	c := e.Command
	if !e.Valid() || c.Kind != "dead_exit" || m.closed || m.session != nil || m.lock == nil || c.Resume.ProfileSHA256 != profileHash(m.p) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithDeadline(ctx, e.Preparation.ExpiresAt)
	defer cancel()
	if ctx.Err() != nil || time.Now().UTC().Before(e.Preparation.PreparedAt) {
		return zero, ErrRecoveryRequired
	}
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return zero, err
	}
	owner := g.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]
	if owner.ClaimSHA256() != c.ExpectedOwnership.ClaimSHA256() {
		return zero, ErrRecoveryRequired
	}
	id := c.Resume.Identity.OperationID
	prepared, err := readPersistentPrepared(m.p.Workspace, id)
	if err != nil {
		return zero, err
	}
	launched, err := readPersistentLaunched(m.p.Workspace, id)
	if err != nil {
		return zero, err
	}
	runtime := *c.ExpectedOwnership.Runtime
	if launched.Validate(prepared) != nil || prepared.CommandSHA256 != c.Resume.SHA256() || prepared.ProfileSHA256 != c.Resume.ProfileSHA256 || prepared.RuntimeProfileSHA256 != m.p.RuntimeShape().SHA256() || prepared.RuntimeUID != m.p.UID || prepared.RuntimeGID != m.p.GID || prepared.BootID != runtime.HostBootID || launched.Process.PID != runtime.PID || launched.Process.StartTicks != runtime.StartTicks || prepared.Cgroup.Device != runtime.CgroupDevice || prepared.Cgroup.Inode != runtime.CgroupInode {
		return zero, ErrRecoveryRequired
	}
	hash, err := prepared.SHA256()
	if err != nil {
		return zero, err
	}
	inventory := transitionDeadInventory(c, prepared, launched)
	if e.Preparation.InventorySHA256 != inventory {
		return zero, ErrRecoveryRequired
	}
	// Interrupted guest shutdown must not be relabeled as a recovered dead exit.
	for _, suffix := range []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"} {
		if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent-shutdown", id+suffix)); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
	}
	if _, found := g.stops[id]; found {
		return zero, ErrRecoveryRequired
	}
	if err = validate(ctx, m.p, prepared, launched); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	intent := id + ".transition-terminal-intent.json"
	if raw, readErr := readJournalMode(filepath.Join(dir, intent), true); readErr == nil {
		var old TransitionTerminalCommand
		if decode(raw, &old) != nil || old.SHA256() != c.SHA256() {
			return zero, ErrProfileConflict
		}
	} else if !os.IsNotExist(readErr) {
		return zero, readErr
	} else if owner.SHA256() != c.ExpectedOwnership.SHA256() {
		return zero, ErrRecoveryRequired
	} else if err = writeExclusive(dir, intent, c); err != nil {
		return zero, err
	}
	result, hasResult := g.transitionTerminated[id]
	if hasResult {
		if !e.AcceptsResult(result) || result.PreparedSHA256 != hash || result.LaunchedSHA256 != snapshotHash(launched) {
			return zero, ErrRecoveryRequired
		}
	} else {
		if owner.SHA256() != c.ExpectedOwnership.SHA256() || e.Preparation.ExistingResultSHA256 != "" {
			return zero, ErrRecoveryRequired
		}
		if err = drain(ctx, m.p, prepared, launched); err != nil {
			return zero, err
		}
		if err = ctx.Err(); err != nil {
			return zero, err
		}
		now := time.Now().UTC()
		result = TransitionTerminalResult{Version: 1, Command: c, Preparation: e.Preparation, PreparedSHA256: hash, LaunchedSHA256: snapshotHash(launched), Exit: &checkpoint.ExitProof{Runtime: runtime, ExitedAt: now}, CompletedAt: now}
		result.Exit.ReceiptSHA256 = result.exitReceiptSHA256()
		if !result.ValidFor(c) {
			return zero, ErrRecoveryRequired
		}
		if err = writeExclusive(dir, id+".transition-terminal.json", result); err != nil {
			return zero, err
		}
	}
	if err = drain(ctx, m.p, prepared, launched); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	store, err := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return zero, err
	}
	defer store.Close()
	if _, err = store.RecordTransitionExit(ctx, c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256, c.Resume.ResumeIdentity(), *result.Exit); err != nil {
		return zero, err
	}
	name := id + ".resume-exited.json"
	if raw, readErr := readJournalMode(filepath.Join(dir, name), true); readErr == nil {
		var old checkpoint.ExitProof
		if decode(raw, &old) != nil || old != *result.Exit {
			return zero, ErrRecoveryRequired
		}
	} else if !os.IsNotExist(readErr) {
		return zero, readErr
	} else if err = writeExclusive(dir, name, *result.Exit); err != nil {
		return zero, err
	}
	return result, nil
}
func transitionDeadInventory(c TransitionTerminalCommand, p PersistentOwnership, l LaunchedOwnership) string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-dead-inventory/v1", struct {
		Command  string
		Prepared PersistentOwnership
		Launched LaunchedOwnership
	}{c.SHA256(), p, l})
}
func (e TransitionTerminalExecution) AcceptsResult(r TransitionTerminalResult) bool {
	if !e.Valid() || !r.ValidFor(e.Command) {
		return false
	}
	if e.Preparation.ExistingResultSHA256 != "" {
		return e.Preparation.ExistingResultSHA256 == r.SHA256()
	}
	return e.Preparation == r.Preparation
}
