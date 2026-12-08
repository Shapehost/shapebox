package hostruntime

import (
	"context"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// transitionSuccessorSettled reports whether a typed transition runtime ended
// in the exact successor capture of this workspace. Suspend records that edge
// in order: RecordTransitionExit (owner.ResumeExit), the transition's
// resume-exited proof, then the successor's suspended receipt whose source
// exit is that same proof. This is the evidence an ordinary owner needs to
// release compute (exact owned process exit), so a settled transition holds no
// compute. Its old capture and target copy stay charged until collection.
//
// Only this edge settles a transition. A stop, terminal, ambiguous or
// never-launched edge, or any record this projection cannot bind to the exact
// successor, leaves the transition unsettled.
func transitionSuccessorSettled(g checkpointProjection, o checkpoint.TransitionOwnership) bool {
	if o.Phase != "transition_exited" && o.Phase != "transition_retired" {
		return false
	}
	if o.Runtime == nil || o.ResumeExit == nil || o.UnlaunchedRetirement != nil || o.AmbiguousRetirement != nil || o.TransitionDisposal != nil {
		return false
	}
	id := o.Resume.OperationID
	r, launched := g.transitionResumed[id]
	exit, exited := g.exited[id]
	if !launched || !exited || exit != *o.ResumeExit || r.Runtime != *o.Runtime || o.ResumeExit.Runtime != r.Runtime {
		return false
	}
	if _, ok := g.stops[id]; ok {
		return false
	}
	if _, ok := g.stopped[id]; ok {
		return false
	}
	if _, ok := g.transitionTerminals[id]; ok {
		return false
	}
	if _, ok := g.transitionAmbiguousIntents[id]; ok {
		return false
	}
	successors := 0
	for sid, s := range g.suspended {
		if s.Command.Source.StartOperationID != id {
			continue
		}
		c, ok := g.suspends[sid]
		if !ok || s.SourceExit != *o.ResumeExit || !transitionSuccessorJournalMatches(g, c) {
			return false
		}
		successors++
	}
	return successors == 1
}

// transitionHistorySettled is true when the workspace has no transition
// records, or when every transition record belongs to a settled successor
// edge. Failure-path families (terminal, ambiguous, never-launched disposal)
// keep the legacy fence closed.
func transitionHistorySettled(g checkpointProjection) bool {
	if len(g.transitionTerminals)+len(g.transitionTerminated)+len(g.transitionAmbiguousIntents)+len(g.transitionAmbiguousResults)+len(g.transitionDisposed)+len(g.transitionAmbiguousDisposed) != 0 {
		return false
	}
	settled := map[string]bool{}
	for source, o := range g.transitionOwners {
		if !transitionSuccessorSettled(g, o) {
			return false
		}
		settled[source] = true
	}
	owned := func(id, source string) bool {
		o, ok := g.transitionOwners[source]
		return ok && settled[source] && o.Resume.OperationID == id
	}
	for id, a := range g.transitionAuthorizations {
		if !owned(id, a.Execution.Request.Command.Manifest.Source.SuspendOperationID) {
			return false
		}
	}
	for id, c := range g.transitionResumes {
		if !owned(id, c.Manifest.Source.SuspendOperationID) {
			return false
		}
	}
	for _, r := range g.transitionPredecessorDisposed {
		t := r.Command.Transition
		if !owned(t.Identity.OperationID, t.Manifest.Source.SuspendOperationID) {
			return false
		}
	}
	return true
}

// readCheckpointSuccessorProjection is the projection for the ordinary
// consumers that act on a transition's successor lineage: ordinary resume and
// its lookup, opening a manager over the suspended successor, ordinary stop of
// that resume, inspection of its stopped receipt, and the close report of a
// helper shutdown with no session. It equals
// readCheckpointProjection unless every transition record is a settled
// successor edge. Every other legacy consumer keeps readCheckpointProjection.
func readCheckpointSuccessorProjection(ctx context.Context, p Profile) (checkpointProjection, error) {
	return successorCheckpointProjection(readCheckpointAccountingProjection(ctx, p))
}

// readCheckpointSuccessorProjectionJ is readCheckpointSuccessorProjection
// from the journal j holds (SEC-90 slice 3).
func readCheckpointSuccessorProjectionJ(ctx context.Context, j *checkpointJournal, p Profile) (checkpointProjection, error) {
	return successorCheckpointProjection(readCheckpointAccountingProjectionJ(ctx, j, p))
}

func successorCheckpointProjection(g checkpointProjection, err error) (checkpointProjection, error) {
	if err == nil && !transitionHistorySettled(g) {
		return g, ErrRecoveryRequired
	}
	return g, err
}
