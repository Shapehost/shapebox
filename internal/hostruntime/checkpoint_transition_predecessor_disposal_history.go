package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
)

type transitionPredecessorDisposalIntent struct {
	PreviousIntentPresent bool                                 `json:"previous_intent_present"`
	Version               int                                  `json:"version"`
	Command               TransitionPredecessorDisposalCommand `json:"command"`
	QuarantineSHA256      string                               `json:"quarantine_sha256"`
}

func (i transitionPredecessorDisposalIntent) validFor(c TransitionPredecessorDisposalCommand) bool {
	return (!i.PreviousIntentPresent || c.PreviousDisposal != nil) && i.Version == 1 && c.Valid() && i.Command.SHA256() == c.SHA256() && i.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && checkpointPrelaunchBounded(i)
}

func verifyTransitionPredecessorDisposalHistory(workspace string, r TransitionPredecessorDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	if err := verifyTransitionPredecessorDisposalBridge(workspace, r.Command); err != nil {
		return err
	}
	id := r.Command.Retirement.Command.Resume.Identity.OperationID
	raw, err := readJournalMode(filepath.Join(workspace, "checkpoint-transition-predecessor-disposals", id+".json"), true)
	if err != nil {
		return err
	}
	var intent transitionPredecessorDisposalIntent
	if decode(raw, &intent) != nil || !intent.validFor(r.Command) {
		return ErrRecoveryRequired
	}
	present, presenceErr := transitionPredecessorDisposalBridgePresence(workspace, r.Command)
	if presenceErr != nil || present != intent.PreviousIntentPresent {
		return ErrRecoveryRequired
	}
	raw, err = readJournalMode(filepath.Join(workspace, "checkpoint-resume-retirements", id+".json"), true)
	if err != nil {
		return err
	}
	var plan resumeRetirementPlan
	if decode(raw, &plan) != nil || snapshotHash(plan) != r.QuarantineSHA256 || snapshotHash(plan) != intent.QuarantineSHA256 || plan.Version != 1 || plan.Command.SHA256() != r.Command.Retirement.Command.SHA256() {
		return ErrRecoveryRequired
	}
	for _, family := range []string{"checkpoint-resume-quarantine", "persistent-disks"} {
		parent := filepath.Join(workspace, family)
		info, err := os.Lstat(parent)
		if os.IsNotExist(err) && family == "persistent-disks" {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
			return ErrRecoveryRequired
		}
		if _, err = os.Lstat(filepath.Join(parent, id)); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	return persistentDeleteResourcesAbsent(id)
}

func transitionPredecessorDisposalLocalAuthority(g checkpointProjection, c TransitionPredecessorDisposalCommand) bool {
	if !c.Valid() {
		return false
	}
	id := c.Retirement.Command.Resume.Identity.OperationID
	if _, legacy := g.resumeDisposed[id]; legacy {
		return false
	}
	r, ok := g.resumeRetired[id]
	if !ok || r.SHA256() != c.Retirement.SHA256() {
		return false
	}
	source := c.Transition.Manifest.Source.SuspendOperationID
	if owner, typed := g.transitionOwners[source]; typed {
		return checkpoint.OwnershipSHA256(owner.PriorOwnership) == checkpoint.OwnershipSHA256(c.Transition.PriorOwnership) && owner.Resume == c.Transition.ResumeIdentity() && owner.Transition == c.Transition.Proof
	}
	return checkpoint.OwnershipSHA256(g.owners[source]) == checkpoint.OwnershipSHA256(c.Transition.PriorOwnership)
}

// A partial old intent can only be resumed when the fresh typed command names
// that exact unchanged legacy command. Its file remains immutable evidence.
func verifyTransitionPredecessorDisposalBridge(workspace string, c TransitionPredecessorDisposalCommand) error {
	_, err := transitionPredecessorDisposalBridgePresence(workspace, c)
	return err
}
func transitionPredecessorDisposalBridgePresence(workspace string, c TransitionPredecessorDisposalCommand) (bool, error) {
	id := c.Retirement.Command.Resume.Identity.OperationID
	raw, err := readJournalMode(filepath.Join(workspace, "checkpoint-resume-disposals", id+".json"), true)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || c.PreviousDisposal == nil {
		return false, ErrRecoveryRequired
	}
	var intent resumeDisposalIntent
	if decode(raw, &intent) != nil || !intent.validFor(*c.PreviousDisposal) || intent.QuarantineSHA256 != c.Retirement.QuarantineSHA256 {
		return false, ErrRecoveryRequired
	}
	return true, nil
}
