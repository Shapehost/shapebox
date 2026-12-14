package machines

import (
	"context"
	"crypto/x509"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Typed transport adapters preserve transaction authority and receipt checks.
// Exporting these methods does not register HTTP or runtime dispatch routes.
func (s *Store) RequestCheckpointTransitionAmbiguous(ctx context.Context, actor, project, machine, key string, expected checkpoint.TransitionOwnership, authority hostruntime.TransitionExecutionAuthorization, prepared hostruntime.PersistentOwnership) (_ TransitionAmbiguousOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionAmbiguous(ctx, actor, project, machine, key, expected, authority, prepared)
}
func (s *Store) PrepareCheckpointTransitionAmbiguous(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionAmbiguousPreparationRequest, executiongrant.Grant, error) {
	return s.prepareTransitionAmbiguous(ctx, leaf, operation, hash)
}
func (s *Store) AuthorizeCheckpointTransitionAmbiguous(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousExecution) (executiongrant.Grant, error) {
	return s.authorizeTransitionAmbiguous(ctx, leaf, input)
}
func (s *Store) CompleteCheckpointTransitionAmbiguous(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousResult) (TransitionAmbiguousOperation, bool, error) {
	return s.completeTransitionAmbiguous(ctx, leaf, input)
}
func (s *Store) RequestCheckpointTransitionAmbiguousDisposal(ctx context.Context, actor, project, machine, key, terminalID string) (_ TransitionAmbiguousDisposalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionAmbiguousDisposal(ctx, actor, project, machine, key, terminalID)
}
func (s *Store) PrepareCheckpointTransitionAmbiguousDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionAmbiguousDisposalPreparationRequest, executiongrant.Grant, error) {
	return s.prepareTransitionAmbiguousDisposal(ctx, leaf, operation, hash)
}
func (s *Store) AuthorizeCheckpointTransitionAmbiguousDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousDisposalExecution) (executiongrant.Grant, error) {
	return s.authorizeTransitionAmbiguousDisposal(ctx, leaf, input)
}
func (s *Store) CompleteCheckpointTransitionAmbiguousDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousDisposalResult) (TransitionAmbiguousDisposalOperation, bool, error) {
	return s.completeTransitionAmbiguousDisposal(ctx, leaf, input)
}
func (s *Store) RequestCheckpointTransitionCleanup(ctx context.Context, actor, project, machine, key string) (_ TransitionCleanupOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionCleanup(ctx, actor, project, machine, key)
}
func (s *Store) AuthorizeCheckpointTransitionCleanup(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionCleanupExecution, executiongrant.Grant, error) {
	return s.authorizeTransitionCleanup(ctx, leaf, operation, hash)
}
func (s *Store) CompleteCheckpointTransitionCleanup(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionCleanupResult) (TransitionCleanupOperation, bool, error) {
	return s.completeTransitionCleanup(ctx, leaf, input)
}
func (s *Store) RequestCheckpointTransitionCollect(ctx context.Context, actor, project, checkpointID, key string) (_ TransitionCollectOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionCollect(ctx, actor, project, checkpointID, key)
}
func (s *Store) AuthorizeCheckpointTransitionCollect(ctx context.Context, leaf *x509.Certificate, id, hash string) (hostruntime.TransitionCollectExecution, executiongrant.Grant, error) {
	return s.authorizeTransitionCollect(ctx, leaf, id, hash)
}
func (s *Store) CompleteCheckpointTransitionCollect(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionCollectResult) (TransitionCollectOperation, bool, error) {
	return s.completeTransitionCollect(ctx, leaf, input)
}
func (s *Store) PrepareCheckpointTransitionResume(ctx context.Context, leaf *x509.Certificate, checkpointID, hash string) (hostruntime.TransitionResumePreparationRequest, executiongrant.Grant, error) {
	return s.prepareTransitionResume(ctx, leaf, checkpointID, hash)
}
func (s *Store) AuthorizeCheckpointTransitionResume(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionResumeExecution) (executiongrant.Grant, error) {
	return s.authorizeTransitionResume(ctx, leaf, input)
}
func (s *Store) CompleteCheckpointTransitionResume(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionResumeResult) (TransitionOperation, bool, error) {
	return s.completeTransitionResume(ctx, leaf, input)
}
func (s *Store) RequestCheckpointTransitionDisposal(ctx context.Context, actor, project, machine, key, terminalID string) (_ TransitionDisposalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionDisposal(ctx, actor, project, machine, key, terminalID)
}
func (s *Store) PrepareCheckpointTransitionDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionDisposalPreparationRequest, executiongrant.Grant, error) {
	return s.prepareTransitionDisposal(ctx, leaf, operation, hash)
}
func (s *Store) AuthorizeCheckpointTransitionDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionDisposalExecution) (executiongrant.Grant, error) {
	return s.authorizeTransitionDisposal(ctx, leaf, input)
}
func (s *Store) CompleteCheckpointTransitionDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionDisposalResult) (TransitionDisposalOperation, bool, error) {
	return s.completeTransitionDisposal(ctx, leaf, input)
}
func (s *Store) RequestCheckpointTransitionOwnershipObservation(ctx context.Context, actor, project, checkpointID string) (_ hostruntime.TransitionOwnershipObservationRequest, _ executiongrant.Grant, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionOwnershipObservation(ctx, actor, project, checkpointID)
}
func (s *Store) CompleteCheckpointTransitionOwnershipObservation(ctx context.Context, leaf *x509.Certificate, result hostruntime.TransitionOwnershipObservationResult) (bool, error) {
	return s.completeTransitionOwnershipObservation(ctx, leaf, result)
}
func (s *Store) RequestCheckpointTransitionPredecessorDisposal(ctx context.Context, actor, project, machine, key, terminalID string) (_ TransitionPredecessorDisposalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionPredecessorDisposal(ctx, actor, project, machine, key, terminalID)
}
func (s *Store) PrepareCheckpointTransitionPredecessorDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionPredecessorDisposalPreparationRequest, executiongrant.Grant, error) {
	return s.prepareTransitionPredecessorDisposal(ctx, leaf, operation, hash)
}
func (s *Store) AuthorizeCheckpointTransitionPredecessorDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionPredecessorDisposalExecution) (executiongrant.Grant, error) {
	return s.authorizeTransitionPredecessorDisposal(ctx, leaf, input)
}
func (s *Store) CompleteCheckpointTransitionPredecessorDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionPredecessorDisposalResult) (TransitionPredecessorDisposalOperation, bool, error) {
	return s.completeTransitionPredecessorDisposal(ctx, leaf, input)
}
func (s *Store) RequestCheckpointTransitionTerminal(ctx context.Context, actor, project, machine, key, kind string, expected checkpoint.TransitionOwnership, unacknowledged ...*hostruntime.TransitionLaunchedIdentity) (_ TransitionTerminalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionTerminal(ctx, actor, project, machine, key, kind, expected, unacknowledged...)
}
func (s *Store) RequestCheckpointTransitionRepair(ctx context.Context, actor, project, machine, key string, expected checkpoint.TransitionOwnership, authority hostruntime.TransitionExecutionAuthorization) (_ TransitionTerminalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionRepair(ctx, actor, project, machine, key, expected, authority)
}
func (s *Store) PrepareCheckpointTransitionTerminal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionTerminalPreparationRequest, executiongrant.Grant, error) {
	return s.prepareTransitionTerminal(ctx, leaf, operation, hash)
}
func (s *Store) AuthorizeCheckpointTransitionTerminal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionTerminalExecution) (executiongrant.Grant, error) {
	return s.authorizeTransitionTerminal(ctx, leaf, input)
}
func (s *Store) CompleteCheckpointTransitionTerminal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionTerminalResult) (TransitionTerminalOperation, bool, error) {
	return s.completeTransitionTerminal(ctx, leaf, input)
}

// CancelCheckpointTransition is the G18 settlement of an admitted transition
// that never obtained launch authority (checkpoint_transition_cancel.go).
func (s *Store) CancelCheckpointTransition(ctx context.Context, actor, project, machine, key string, in TransitionCancelRequest) (_ TransitionCancelOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.cancelCheckpointTransition(ctx, actor, project, machine, key, in)
}

func (s *Store) AdmitCheckpointTransition(ctx context.Context, actor, project, machine, key, preparation string) (result TransitionOperation, replay bool, admissionErr error) {
	defer unknownIsUnauthorized(&admissionErr)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, false, err
	}
	defer func() { admissionErr = rollbackAdmission(tx, admissionErr) }()
	result, replay, err = s.admitCheckpointTransitionTx(ctx, tx, actor, project, machine, key, preparation)
	if err != nil {
		return result, false, err
	}
	if replay {
		return confirmedRelease(result, true, tx.Commit())
	}
	return confirmedRelease(result, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "checkpoint.transition", "machine.checkpoint-transition", project, machine, result.Command.OperationID)))
}

func (s *Store) RequestCheckpointTransitionNoDelivery(ctx context.Context, actor, project, machine, key string, expected checkpoint.TransitionOwnership, authority hostruntime.TransitionExecutionAuthorization) (_ TransitionTerminalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.requestTransitionNoDelivery(ctx, actor, project, machine, key, expected, authority)
}
