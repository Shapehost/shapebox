package hostruntime

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"path/filepath"
	"time"
)

// Called under the original shutdown fencing defer; failures still kill the owned child.
func (m *PersistentManager) stopTransitionCheckpointLocked() (bool, error) {
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	raw, err := readJournalMode(filepath.Join(dir, m.active.OperationID+".transition-resume-intent.json"), true)
	var c TransitionResumeCommand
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
	owner, found, err := store.LookupTransitionOwnership(ctx, c.Manifest.CheckpointID, c.ManifestSHA256)
	if err != nil || !found {
		return true, errors.Join(ErrRecoveryRequired, err)
	}
	expected := c.ResumeIdentity()
	if owner.Resume != expected {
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
		if _, err = store.RecordTransitionExit(ctx, c.Manifest.CheckpointID, c.ManifestSHA256, expected, proof); err != nil {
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
