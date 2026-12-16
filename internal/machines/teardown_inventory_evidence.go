package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

type teardownInventoryEvidence struct {
	// Preserve the actual lookup keys separately from the review request.
	qualificationNode, qualificationChallenge string
	Generation                                hostruntime.HostGeneration
	QualificationReceiptSHA256                string
	Owners                                    []teardownTerminalProof
	Paired                                    *teardownPairedProofs
	// Derived from the validated terminal commands in owner operation order.
	// Never included in the signed inventory.
	ordinary        []teardownproof.Assignment
	snapshotResults map[string]pairedAuditResults
}

type teardownTerminalProof = teardownproof.Terminal
type teardownPairedProofs = teardownproof.Paired
type teardownSnapshotProof = teardownproof.Snapshot

// The disk journal hashes compact typed JSON, not the PostgreSQL JSONB
// rendering or the outer stop operation. A checkpoint cleanup persists the
// complete result, including the nested delete receipt.
func (e *teardownInventoryEvidence) record(owner hostruntime.RecoveryOwnerClaim, generation string, status hostruntime.PersistentStatus, deletion any) error {
	var receipt hostruntime.DeleteReceipt
	switch v := deletion.(type) {
	case hostruntime.DeleteReceipt:
		receipt = v
	case hostruntime.CheckpointCleanupResult:
		receipt = v.Deleted
	default:
		return ErrConflict
	}
	if !commandID.MatchString(status.OperationID) || receipt.OriginalOperationID != status.OperationID || receipt.CommandSHA256 != status.CommandSHA256 {
		return ErrConflict
	}
	digest := func(v any) (string, error) {
		data, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}
	stop, err := digest(status)
	if err != nil {
		return err
	}
	del, err := digest(deletion)
	if err != nil {
		return err
	}
	e.Owners = append(e.Owners, teardownTerminalProof{Owner: owner, HeadOperationID: status.OperationID, GenerationSHA256: generation, StopSHA256: stop, DeleteSHA256: del})
	return nil
}
