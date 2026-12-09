package hostruntime

import (
	"context"
	"os"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// ordinaryCleanupChain reconstructs historical receipts without inventing an
// acknowledged failed resume. Existing collection receipts are included exactly;
// collections performed by this cleanup use separate journals and do not enter
// the historical commitment.
type ordinaryCleanupChain struct {
	Entries   []OrdinaryResumeCleanupChainEntry  `json:"entries"`
	Suspended []SuspendResult                    `json:"-"`
	Resumes   []ResumeCommand                    `json:"-"`
	Accepted  map[string]ResumeResult            `json:"-"`
	Collected map[string]CheckpointCollectResult `json:"-"`
}

func readOrdinaryCleanupChain(ctx context.Context, p Profile, c OrdinaryResumeCleanupCommand, g checkpointProjection) (ordinaryCleanupChain, error) {
	return readOrdinaryCleanupChainBound(ctx, p.Workspace, profileHash(p), c, g)
}
func readOrdinaryCleanupChainBound(ctx context.Context, workspace, profile string, c OrdinaryResumeCleanupCommand, g checkpointProjection) (ordinaryCleanupChain, error) {
	p := Profile{Workspace: workspace}
	return ordinaryCleanupChainFrom(ctx, profile, c, g, ordinaryCleanupChainSources{
		collected: func(id string) (*CheckpointCollectResult, error) {
			_, completed := checkpointCollectPaths(p.Workspace, id)
			raw, err := readCheckpointCleanupFile(completed)
			if os.IsNotExist(err) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			var receipt CheckpointCollectResult
			if decode(raw, &receipt) != nil || !receipt.ValidFor(receipt.Command) {
				return nil, ErrRecoveryRequired
			}
			verified, found, err := readCheckpointCollected(ctx, p, receipt.Command)
			if err != nil || !found {
				return nil, ErrRecoveryRequired
			}
			return &verified, nil
		},
		prepared: func(id string) (PersistentOwnership, error) { return readPersistentPrepared(p.Workspace, id) },
		lineageEmpty: func() error {
			lineage, err := readRestartLineage(p.Workspace)
			if err != nil || len(lineage.Records) != 0 {
				return ErrRecoveryRequired
			}
			return nil
		},
	})
}

// ordinaryCleanupChainSources supplies the durable records the chain reads
// besides the checkpoint projection: an existing checkpoint collection receipt
// (nil when absent), a runtime preparation record, and restart lineage
// absence. The executor reads them from the protected workspace; the reboot
// inventory supplies the same records from its pinned snapshot, so both apply
// exactly one chain rule.
type ordinaryCleanupChainSources struct {
	collected    func(checkpointID string) (*CheckpointCollectResult, error)
	prepared     func(operationID string) (PersistentOwnership, error)
	lineageEmpty func() error
}

func ordinaryCleanupChainFrom(ctx context.Context, profile string, c OrdinaryResumeCleanupCommand, g checkpointProjection, src ordinaryCleanupChainSources) (ordinaryCleanupChain, error) {
	out := ordinaryCleanupChain{Accepted: map[string]ResumeResult{}, Collected: map[string]CheckpointCollectResult{}}
	fail := func() (ordinaryCleanupChain, error) { return ordinaryCleanupChain{}, ErrRecoveryRequired }
	if !c.Valid() || c.ProfileSHA256 != profile || len(g.suspends) != len(c.Checkpoints) || len(g.suspended) != len(c.Checkpoints) || len(g.resumes) != len(c.Checkpoints) || len(g.resumed) != len(c.Checkpoints)-1 || len(g.resumeRetirements) != 0 || len(g.aborts) != 0 || len(g.coldClaims) != 0 || len(g.transitionResumes) != 0 || len(g.ordinaryTerminals) != 1 || len(g.ordinaryDisposed) != 1 {
		return fail()
	}
	failed := c.Disposal.Command.Recovery.Command.Resume
	terminal, ok := g.ordinaryTerminals[failed.Identity.OperationID]
	if !ok || terminal.SHA256() != c.Disposal.Command.Recovery.SHA256() {
		return fail()
	}
	disposed, ok := g.ordinaryDisposed[failed.Identity.OperationID]
	if !ok || disposed.SHA256() != c.Disposal.SHA256() {
		return fail()
	}
	byCheckpoint := map[string]SuspendResult{}
	byManifest := map[string]ResumeCommand{}
	for _, s := range g.suspended {
		byCheckpoint[s.Manifest.CheckpointID] = s
	}
	for _, r := range g.resumes {
		if _, dup := byManifest[r.Manifest.CheckpointID]; dup {
			return fail()
		}
		byManifest[r.Manifest.CheckpointID] = r
	}
	for _, pin := range c.Checkpoints {
		s, ok := byCheckpoint[pin.CheckpointID]
		if !ok || s.Manifest.SHA256() != pin.ManifestSHA256 {
			return fail()
		}
		if s.Manifest.Resources != failed.Manifest.Resources || s.Manifest.Compatibility != failed.Manifest.Compatibility || !ordinaryCleanupSameSourceEnvelope(s.Manifest.Source, failed.Manifest.Source) {
			return fail()
		}

		r, ok := byManifest[pin.CheckpointID]
		if !ok {
			return fail()
		}
		var accepted *ResumeResult
		if r.Identity.OperationID == failed.Identity.OperationID {
			if r.SHA256() != failed.SHA256() || checkpoint.OwnershipSHA256(g.owners[s.Command.Source.SuspendOperationID]) != checkpoint.OwnershipSHA256(c.Disposal.Command.Recovery.Command.ExpectedOwnership) {
				return fail()
			}
		} else {
			a, ok := g.resumed[r.Identity.OperationID]
			if !ok || !a.ValidFor(r) {
				return fail()
			}
			accepted = &a
			out.Accepted[r.Identity.OperationID] = a
		}
		collected, err := src.collected(pin.CheckpointID)
		if err != nil {
			return fail()
		}
		if collected != nil {
			out.Collected[pin.CheckpointID] = *collected
		}
		entry, err := OrdinaryResumeCleanupChainEntryFor(s, r, accepted, collected)
		if err != nil {
			return fail()
		}
		out.Entries = append(out.Entries, entry)
		out.Suspended = append(out.Suspended, s)
		out.Resumes = append(out.Resumes, r)
	}
	if OrdinaryResumeCleanupChainSHA256(out.Entries) != c.ChainSHA256 {
		return fail()
	}
	seen := map[string]bool{}
	current := failed.Manifest
	for {
		if seen[current.CheckpointID] {
			return fail()
		}
		seen[current.CheckpointID] = true
		s := byCheckpoint[current.CheckpointID]
		source := current.Source
		previous, ok := out.Accepted[source.StartOperationID]
		if !ok {
			if source.Generation != 1 || source.StartOperationID != c.StartOperationID || source.StartCommandSHA256 != c.StartCommandSHA256 || source.DiskOwnerOperationID != c.DiskOwnerOperationID || len(seen) != len(c.Checkpoints) {
				return fail()
			}
			prepared, err := src.prepared(c.StartOperationID)
			if err != nil || prepared.CommandSHA256 != c.StartCommandSHA256 || prepared.ProfileSHA256 != c.ProfileSHA256 || prepared.BootID != current.Compatibility.HostBootID {
				return fail()
			}
			// A restart lineage is outside this initial generation-one contract.
			if src.lineageEmpty() != nil {
				return fail()
			}

			break
		}
		identity := previous.Command.Identity
		if previous.Runtime != s.SourceExit.Runtime || source.StartCommandSHA256 != previous.Command.SHA256() || source.Generation != identity.MachineGeneration || source.AssignmentID != identity.AssignmentID || source.AssignmentEpoch != identity.AssignmentEpoch || source.NodeGenerationSHA256 != identity.NodeGenerationSHA256 || source.ProjectID != failed.Manifest.Source.ProjectID || source.MachineID != failed.Manifest.Source.MachineID || source.NodeID != failed.Manifest.Source.NodeID || source.ProfileSHA256 != c.ProfileSHA256 || source.DiskOwnerOperationID != c.DiskOwnerOperationID {
			return fail()
		}
		current = previous.Command.Manifest
	}
	return out, ctx.Err()
}

// Only the operation/assignment chronology may change within this ordinary chain.
// Immutable source environment, tenant, profile and guest-boot bindings must agree.
func ordinaryCleanupSameSourceEnvelope(a, b checkpoint.Source) bool {
	a.Generation = b.Generation
	a.AssignmentID = b.AssignmentID
	a.AssignmentEpoch = b.AssignmentEpoch
	a.StartOperationID = b.StartOperationID
	a.StartCommandSHA256 = b.StartCommandSHA256
	a.SuspendOperationID = b.SuspendOperationID
	a.SuspendCommandSHA256 = b.SuspendCommandSHA256
	return a == b
}
