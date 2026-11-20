package hostruntime

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"path/filepath"
	"time"
)

// Service shutdown may always fence an owned child, but it must never synthesize
// an ordinary stopped receipt for checkpoint lineage or silently release its pin.
func (m *PersistentManager) stopCheckpointLocked() (handled bool, resultErr error) {
	// Storage corruption must never prevent fencing an owned live child. Failed
	// bookkeeping retains the durable claim and reports uncertainty after kill.
	defer func() {
		if handled && resultErr != nil && m.session != nil {
			stopErr := m.session.Stop()
			if stopErr == nil {
				m.session = nil
			}
			resultErr = errors.Join(resultErr, stopErr)
		}
	}()
	if checkpointLifecycleFence(m.p.Workspace) == nil {
		return false, nil
	}
	if m.session == nil {
		// A settled transition successor closes as the live helper's suspended
		// successor does; any other transition record still reports recovery.
		graph, err := readCheckpointSuccessorProjection(context.Background(), m.p)
		if err != nil || graph.active {
			return true, errors.Join(ErrRecoveryRequired, err)
		}
		return true, nil
	}
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	if m.active.State == "suspended" {
		// Suspend persisted the verified source exit before this in-memory state.
		// Keep its durable storage ownership; closing the helper is not retirement.
		if err := m.session.Stop(); err != nil {
			return true, err
		}
		m.session = nil
		return true, nil
	}
	if _, err := os.Lstat(filepath.Join(dir, m.active.OperationID+".transition-resume-intent.json")); err == nil {
		return m.stopTransitionCheckpointLocked()
	} else if !os.IsNotExist(err) {
		return true, err
	}
	raw, err := readJournalMode(filepath.Join(dir, m.active.OperationID+".resume-intent.json"), true)
	var c ResumeCommand
	if err != nil || decode(raw, &c) != nil || !c.Valid() || c.Identity.OperationID != m.active.OperationID || c.SHA256() != m.active.CommandSHA256 {
		// Uncertain suspend/capture still needs exact process fencing on shutdown.
		// Preserve the original intent and report uncertainty rather than cold-stop.
		return true, ErrRecoveryRequired
	}
	b, ok := m.session.(persistentCheckpointBackend)
	if !ok {
		return true, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return true, err
	}
	defer store.Close()
	owner, err := store.Ownership(ctx, c.Manifest.CheckpointID, c.ManifestSHA256)
	if err != nil {
		return true, err
	}
	expected := c.ResumeIdentity()
	if owner.Resume == nil || *owner.Resume != expected {
		return true, ErrRecoveryRequired
	}
	var proof checkpoint.ExitProof
	if owner.ResumeExit != nil {
		// A lost receipt write must replay the already durable exact exit proof.
		// Stop is idempotent and still checks any remaining owned cleanup.
		if err = m.session.Stop(); err != nil {
			return true, err
		}
		proof = *owner.ResumeExit
	} else {
		identity, err := b.CheckpointExit(ctx)
		if err != nil {
			return true, err
		}
		proof = checkpoint.ExitProof{Runtime: identity, ExitedAt: time.Now().UTC()}
		proof.ReceiptSHA256 = snapshotHash(struct {
			Manifest string
			Runtime  checkpoint.RuntimeIdentity
			ExitedAt time.Time
		}{c.ManifestSHA256, identity, proof.ExitedAt})
		if _, err = store.RecordResumeExit(ctx, c.Manifest.CheckpointID, c.ManifestSHA256, expected, proof); err != nil {
			return true, err
		}
	}
	name := c.Identity.OperationID + ".resume-exited.json"
	if raw, readErr := readJournalMode(filepath.Join(dir, name), true); readErr == nil {
		var old checkpoint.ExitProof
		if decode(raw, &old) != nil || old != proof {
			return true, ErrRecoveryRequired
		}
	} else if !os.IsNotExist(readErr) {
		return true, readErr
	} else if err = writeExclusive(dir, name, proof); err != nil {
		return true, err
	}
	m.session = nil
	m.active.State = "checkpoint_exited"
	return true, nil
}
