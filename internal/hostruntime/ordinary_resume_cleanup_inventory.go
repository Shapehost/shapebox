package hostruntime

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Inventory entire skipped parent families, not only command-listed trees.
// Unknown siblings are retained and never made eligible by a cleanup receipt.
func ordinaryCleanupParentInventory(ctx context.Context, workspace string, c OrdinaryResumeCleanupCommand, chain ordinaryCleanupChain, complete bool) error {
	runtimes := map[string]bool{}
	captures := map[string]bool{}
	storeNames := map[string]bool{}
	if !complete {
		runtimes[c.DiskOwnerOperationID] = true
		for id := range chain.Accepted {
			runtimes[id] = true
		}
		for _, pin := range c.Checkpoints {
			captures[pin.CheckpointID] = true
			storeNames[pin.CheckpointID] = true
		}
	}
	for family, allowed := range map[string]map[string]bool{"persistent-disks": runtimes, "checkpoint-captures": captures, "ordinary-resume-quarantine": {}} {
		if err := ordinaryCleanupFamilyInventory(workspace, family, allowed); err != nil {
			return err
		}
	}
	store, err := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if err != nil {
		return err
	}
	defer store.Close()
	for _, pin := range c.Checkpoints {
		published, err := store.ReadPublicationMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
		if err != nil {
			return err
		}
		if published {
			storeNames[pin.CheckpointID+".provenance.json"] = true
		}
		storeNames[pin.CheckpointID+".ownership.json"] = true
		suffixes := []string{".collection-intent.json", ".collected.json"}
		if pin.CheckpointID == c.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID {
			if !complete {
				recovery := c.Disposal.Command.Recovery
				authority := checkpoint.OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: c.OperationID, OwnershipSHA256: checkpoint.OwnershipSHA256(recovery.Command.ExpectedOwnership), RecoverySHA256: recovery.SHA256(), DisposalSHA256: c.Disposal.SHA256(), TerminalAt: c.Disposal.CompletedAt}
				for _, stage := range checkpoint.OrdinaryTerminalPublicationStages(pin.CheckpointID, authority) {
					if _, stageErr := os.Lstat(filepath.Join(workspace, "checkpoint-artifacts", stage)); stageErr == nil {
						if stageErr = store.ValidateOrdinaryTerminalPublicationStage(ctx, pin.CheckpointID, authority, stage); stageErr != nil {
							return stageErr
						}
						storeNames[stage] = true
					} else if !os.IsNotExist(stageErr) {
						return stageErr
					}
				}
			}
			suffixes = []string{".ordinary-collection-intent.json", ".ordinary-collected.json"}
		}
		for _, suffix := range suffixes {
			name := pin.CheckpointID + suffix
			if complete {
				storeNames[name] = true
			} else if _, err = os.Lstat(filepath.Join(workspace, "checkpoint-artifacts", name)); err == nil {
				storeNames[name] = true
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	if err = ordinaryCleanupFamilyInventory(workspace, "checkpoint-artifacts", storeNames); err != nil {
		return err
	}
	if complete {
		for name := range storeNames {
			if _, err = readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-artifacts", name)); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func ordinaryCleanupFamilyInventory(workspace, name string, allowed map[string]bool) error {
	if len(allowed) > 5*1024 {
		return ErrRecoveryRequired
	}
	path := filepath.Join(workspace, name)
	named, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !named.IsDir() || named.Mode().Perm() != 0700 || !ownedByCurrentUser(named) {
		return ErrRecoveryRequired
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	held, err := f.Stat()
	if err != nil || !os.SameFile(named, held) {
		return ErrRecoveryRequired
	}
	names, err := f.Readdirnames(5*1024 + 1)
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > 5*1024 {
		return ErrRecoveryRequired
	}
	for _, entry := range names {
		if !allowed[entry] {
			return ErrRecoveryRequired
		}
	}
	return nil
}
