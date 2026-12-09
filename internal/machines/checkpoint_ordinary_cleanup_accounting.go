package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"sort"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func ordinaryCleanupChainPins(chain ordinaryRecoverySourceChain) ([]hostruntime.CheckpointPin, string, error) {
	pins := make([]hostruntime.CheckpointPin, 0, len(chain.Checkpoints))
	entries := make([]hostruntime.OrdinaryResumeCleanupChainEntry, 0, len(chain.Checkpoints))
	for _, cp := range chain.Checkpoints {
		if cp.SuspendReceipt == nil || cp.ResumeCommand == nil || cp.ResumeCommand.CheckpointResume == nil {
			return nil, "", ErrConflict
		}
		e, err := hostruntime.OrdinaryResumeCleanupChainEntryFor(*cp.SuspendReceipt, *cp.ResumeCommand.CheckpointResume, cp.ResumeReceipt, cp.CollectReceipt)
		if err != nil {
			return nil, "", ErrConflict
		}
		pins = append(pins, hostruntime.CheckpointPin{CheckpointID: e.CheckpointID, ManifestSHA256: e.ManifestSHA256})
		entries = append(entries, e)
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i].CheckpointID < pins[j].CheckpointID })
	sort.Slice(entries, func(i, j int) bool { return entries[i].CheckpointID < entries[j].CheckpointID })
	hash := hostruntime.OrdinaryResumeCleanupChainSHA256(entries)
	if hash == "" {
		return nil, "", ErrConflict
	}
	return pins, hash, nil
}
func ordinaryCleanupAllocation(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, disposal hostruntime.OrdinaryResumeDisposalResult) (ordinaryRecoverySourceChain, hostruntime.OrdinaryResumeCleanupAmounts, error) {
	var chain ordinaryRecoverySourceChain
	var amounts hostruntime.OrdinaryResumeCleanupAmounts
	if !disposal.ValidFor(disposal.Command) || cp.State != "resume_recovering" || cp.ResumeCommand == nil {
		return chain, amounts, ErrConflict
	}
	accepted, err := readOrdinaryResumeDisposal(ctx, tx, disposal.Command.OperationID)
	if err != nil {
		return chain, amounts, err
	}
	if accepted.Result == nil || accepted.Result.SHA256() != disposal.SHA256() {
		return chain, amounts, ErrConflict
	}
	check := cp
	check.State = "resuming"
	if _, err = checkpointPrelaunchCurrent(ctx, tx, check); err != nil {
		return chain, amounts, err
	}
	recovery, err := readOrdinaryResumeRecovery(ctx, tx, disposal.Command.Recovery.Command.OperationID)
	if err != nil {
		return chain, amounts, err
	}
	chain, err = ordinaryRecoveryChain(ctx, tx, cp, recovery)
	if err != nil {
		return chain, amounts, err
	}
	source := chain.Source
	if source.Generation != 1 || source.PreviousOperationID != "" || source.SnapshotID != "" || source.RestoreIdentity != nil || source.ColdOrigin != nil || source.OperationID != disposal.Command.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID {
		return chain, amounts, ErrConflict
	}
	var held bool
	if err = tx.QueryRowContext(ctx, `SELECT released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL AND vcpus=$2 AND memory_mib=$3 AND disk_mib=$4 FROM machine_reservations WHERE machine_id=$1 FOR UPDATE`, cp.MachineID, source.ReservedVCPUs, source.ReservedMemoryMiB, source.ReservedDiskMiB).Scan(&held); err != nil || !held {
		if err != nil {
			return chain, amounts, err
		}
		return chain, amounts, ErrConflict
	}
	var outstanding bool
	// Independently retained ready snapshots/publications are not removed or
	// released here. Active source users and import holds need their own proof.
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled')) OR EXISTS(SELECT 1 FROM terminal_sessions WHERE machine_id=$1 AND phase<>'closed') OR EXISTS(SELECT 1 FROM disk_snapshots WHERE source_machine_id=$1 AND state='capturing') OR EXISTS(SELECT 1 FROM snapshot_restore_references WHERE machine_id=$1 AND released_at IS NULL) OR EXISTS(SELECT 1 FROM publication_restore_references WHERE machine_id=$1 AND released_at IS NULL)`, cp.MachineID).Scan(&outstanding); err != nil {
		return chain, amounts, err
	}
	if outstanding {
		return chain, amounts, ErrConflict
	}
	add := func(dst *int64, values ...int64) bool {
		for _, v := range values {
			if v < 0 || *dst > math.MaxInt64-v {
				return false
			}
			*dst += v
		}
		return true
	}
	for _, entry := range chain.Checkpoints {
		manifest := entry.SuspendReceipt.Manifest
		anchor := disposal.Command.Recovery.Command.Resume.Manifest
		if manifest.Source.DiskOwnerOperationID != anchor.Source.DiskOwnerOperationID || manifest.Source.ProfileSHA256 != anchor.Source.ProfileSHA256 || manifest.Source.RuntimeProfileSHA256 != anchor.Source.RuntimeProfileSHA256 || manifest.Source.ArtifactPolicyID != anchor.Source.ArtifactPolicyID || manifest.Resources != anchor.Resources || manifest.Compatibility != anchor.Compatibility || manifest.Artifacts.Root.Bytes != disposal.Command.Recovery.Command.Prepared.RootSize || manifest.Artifacts.Data.Bytes != disposal.Command.Recovery.Command.Prepared.DataSize {
			return chain, amounts, ErrConflict
		}
		a := manifest.Artifacts
		amounts.CheckpointCount++
		if !add(&amounts.CheckpointBytes, a.Root.Bytes, a.Data.Bytes, a.Memory.Bytes, a.State.Bytes) {
			return chain, amounts, ErrConflict
		}
		if entry.ResumeReceipt != nil {
			amounts.SourceCopyCount++
			if !add(&amounts.SourceCopyBytes, a.Root.Bytes, a.Data.Bytes) {
				return chain, amounts, ErrConflict
			}
		}
		var released bool
		var disk int64
		var receipt []byte
		if err = tx.QueryRowContext(ctx, `SELECT released_at IS NOT NULL,disk_mib,release_receipt FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND project_id=$2 AND node_id=$3 FOR UPDATE`, entry.ID, cp.ProjectID, cp.NodeID).Scan(&released, &disk, &receipt); err != nil {
			return chain, amounts, err
		}
		budget := entry.ResumeCommand.Template.MemoryMiB + entry.ResumeCommand.Template.DiskMiB + 64
		if entry.State == "retired" {
			var prior hostruntime.CheckpointCollectResult
			if !released || entry.CollectReceipt == nil || json.Unmarshal(receipt, &prior) != nil || !sameCheckpointJSON(prior, entry.CollectReceipt) {
				return chain, amounts, ErrConflict
			}
			continue
		}
		want := 3 * budget
		if entry.ID == cp.ID {
			want = 2 * budget
			var raw []byte
			var releaseOp string
			var releasedCopy int64
			if err = tx.QueryRowContext(ctx, `SELECT receipt,release_operation_id,copy_disk_mib FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1 AND checkpoint_id=$2`, entry.ResumeCommand.OperationID, entry.ID).Scan(&raw, &releaseOp, &releasedCopy); err != nil {
				return chain, amounts, err
			}
			var recorded hostruntime.OrdinaryResumeDisposalResult
			if json.Unmarshal(raw, &recorded) != nil || recorded.SHA256() != disposal.SHA256() || releaseOp != disposal.Command.OperationID || releasedCopy != budget {
				return chain, amounts, ErrConflict
			}
		}
		if released || disk != want {
			return chain, amounts, ErrConflict
		}
	}
	amounts.OriginalRootBytes = disposal.Command.Recovery.Command.Prepared.RootSize
	amounts.OriginalDataBytes = disposal.Command.Recovery.Command.Prepared.DataSize
	return chain, amounts, nil
}
