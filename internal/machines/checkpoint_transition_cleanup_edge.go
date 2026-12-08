package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// transitionCleanupEdge uses only previously accepted typed receipts. It does
// not infer death from silence, change historical generations or create exits.
func transitionCleanupEdge(ctx context.Context, tx *sql.Tx, cp CheckpointOperation) (hostruntime.TransitionCleanupEdge, error) {
	var edge hostruntime.TransitionCleanupEdge
	if cp.ResumeCommand == nil || cp.ResumeCommand.CheckpointTransition == nil {
		return edge, ErrConflict
	}
	r, err := readTransitionOperation(ctx, tx, cp.ResumeCommand.OperationID)
	if err != nil {
		return edge, err
	}
	edge.Resume = *r.Command.CheckpointTransition
	var operation string
	err = tx.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind IN('dead_exit','never_launched','ambiguous') AND result IS NOT NULL`, r.Command.OperationID).Scan(&operation)
	if err == nil {
		var kind string
		if err = tx.QueryRowContext(ctx, `SELECT kind FROM checkpoint_transition_lifecycle WHERE operation_id=$1`, operation).Scan(&kind); err != nil {
			return edge, err
		}
		if kind == "ambiguous" {
			terminal, err := readTransitionAmbiguous(ctx, tx, operation)
			if err != nil || terminal.Result == nil {
				return edge, ErrConflict
			}
			edge.Ambiguous = terminal.Result
			edge.Ownership = terminal.Command.ExpectedOwnership
			retirement := terminal.Result.StoreRetirement()
			edge.Ownership.AmbiguousRetirement = &retirement
			edge.Ownership.Phase = "transition_ambiguous_quarantined"
			edge.Ownership.Revision++
			if err = tx.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind='ambiguous_disposal' AND result IS NOT NULL`, r.Command.OperationID).Scan(&operation); err != nil {
				return edge, err
			}
			disposal, err := readTransitionAmbiguousDisposal(ctx, tx, operation)
			if err != nil {
				return edge, err
			}
			edge.AmbiguousDisposal = disposal.Result
		} else {
			terminal, err := readTransitionTerminal(ctx, tx, operation)
			if err != nil || terminal.Result == nil {
				return edge, ErrConflict
			}
			edge.Terminal = terminal.Result
			edge.Ownership = terminal.Command.ExpectedOwnership
			edge.Ownership.Revision++
			if kind == "dead_exit" {
				edge.Ownership.ResumeExit = terminal.Result.Exit
				edge.Ownership.Phase = "transition_exited"
			} else {
				retirement := terminal.Result.StoreRetirement()
				edge.Ownership.UnlaunchedRetirement = &retirement
				edge.Ownership.Phase = "transition_quarantined"
				if err = tx.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind='disposal' AND result IS NOT NULL`, r.Command.OperationID).Scan(&operation); err != nil {
					return edge, err
				}
				disposal, err := readTransitionDisposal(ctx, tx, operation)
				if err != nil {
					return edge, err
				}
				edge.Disposal = disposal.Result
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return edge, err
	} else {
		// A successor suspension or protected graceful/service observation carries
		// the actual exit. Neither branch relabels it as a dead-process recovery.
		var raw []byte
		err = tx.QueryRowContext(ctx, `SELECT result FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1 AND result IS NOT NULL`, r.Command.OperationID).Scan(&raw)
		if err == nil {
			var observed hostruntime.TransitionOwnershipObservationResult
			if json.Unmarshal(raw, &observed) != nil || !observed.ValidFor(observed.Request) || r.Result == nil || !sameCheckpointJSON(observed.Request.Resume, r.Result) {
				return edge, ErrConflict
			}
			edge.Ownership = observed.Ownership
		} else if !errors.Is(err, sql.ErrNoRows) {
			return edge, err
		} else {
			if r.Result == nil {
				return edge, ErrConflict
			}
			if err = tx.QueryRowContext(ctx, `SELECT suspend_receipt FROM machine_checkpoints WHERE machine_id=$1 AND source_operation_id=$2 AND suspend_receipt IS NOT NULL`, cp.MachineID, r.Command.OperationID).Scan(&raw); err != nil {
				return edge, err
			}
			var successor hostruntime.SuspendResult
			if json.Unmarshal(raw, &successor) != nil || !successor.ValidFor(successor.Command) || successor.SourceExit.Runtime != r.Result.Runtime {
				return edge, ErrConflict
			}
			edge.Ownership = transitionExpectedOwner(r)
			edge.Ownership.ResumeExit = &successor.SourceExit
			edge.Ownership.Phase = "transition_exited"
			edge.Ownership.Revision++
		}
	}
	if !edge.Valid() {
		return edge, ErrConflict
	}
	return edge, nil
}
