package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// checkpointDisposalReferences reads immutable terminal receipts, never intent
// rows or guessed filesystem absence. Node/machine locks held by the caller
// serialize this proof with retirement and disposal admission/completion.
func checkpointDisposalReferences(ctx context.Context, tx *sql.Tx, cp CheckpointOperation) ([]checkpoint.ResumeRetirementDisposalReference, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.result,d.result,t.result FROM checkpoint_resume_retirements r LEFT JOIN checkpoint_resume_disposals d ON d.retirement_operation_id=r.operation_id LEFT JOIN checkpoint_transition_lifecycle t ON t.retired_resume_operation_id=r.resume_operation_id AND t.kind='predecessor_disposal' WHERE r.checkpoint_id=$1 AND r.refusal IS NULL LIMIT 17`, cp.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pair struct {
		retirement hostruntime.CheckpointResumeRetirementResult
		reference  checkpoint.ResumeRetirementDisposalReference
	}
	var pairs []pair
	for rows.Next() {
		var r, d, typed []byte
		if err = rows.Scan(&r, &d, &typed); err != nil {
			return nil, err
		}
		var p pair
		if json.Unmarshal(r, &p.retirement) != nil || !p.retirement.ValidFor(p.retirement.Command) || cp.SuspendReceipt == nil || p.retirement.Command.Resume.ManifestSHA256 != cp.SuspendReceipt.Manifest.SHA256() {
			return nil, ErrConflict
		}
		if len(d) > 0 && len(typed) > 0 {
			return nil, ErrConflict
		}
		if len(typed) > 0 {
			var disposal hostruntime.TransitionPredecessorDisposalResult
			if json.Unmarshal(typed, &disposal) != nil || !disposal.ValidFor(disposal.Command) || disposal.Command.Retirement.SHA256() != p.retirement.SHA256() {
				return nil, ErrConflict
			}
			p.reference = disposal.StoreDisposal()
		} else {
			var disposal hostruntime.CheckpointResumeDisposalResult
			if json.Unmarshal(d, &disposal) != nil || !disposal.ValidFor(disposal.Command) || disposal.Command.Retirement.SHA256() != p.retirement.SHA256() {
				return nil, ErrConflict
			}
			p.reference = disposal.StoreDisposal()
		}

		pairs = append(pairs, p)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(pairs) == 0 {
		return nil, nil
	}
	if len(pairs) > checkpoint.MaxRetiredResumeAttempts {
		return nil, ErrConflict
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].retirement.Command.Resume.Identity.MachineGeneration < pairs[j].retirement.Command.Resume.Identity.MachineGeneration
	})
	refs := make([]checkpoint.ResumeRetirementDisposalReference, len(pairs))
	var owner checkpoint.Ownership
	for i, p := range pairs {
		if i > 0 && !sameCheckpointJSON(p.retirement.Command.ExpectedOwnership.RetiredAttempts, owner.RetiredAttempts) {
			return nil, ErrConflict
		}
		owner, err = p.retirement.Command.ExpectedOwnership.WithUnlaunchedRetirement(p.retirement.Command.Resume.Manifest, p.retirement.StoreRetirement())
		if err != nil || len(owner.RetiredAttempts) != i+1 {
			return nil, ErrConflict
		}
		refs[i] = p.reference
	}
	if !checkpoint.ResumeDisposalsValidFor(cp.SuspendReceipt.Manifest, owner, refs) {
		return nil, ErrConflict
	}
	return refs, nil
}
