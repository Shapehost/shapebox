package hostruntime

import (
	"os"
	"path/filepath"
)

type transitionAmbiguousDisposalIntent struct {
	Version          int                                `json:"version"`
	Command          TransitionAmbiguousDisposalCommand `json:"command"`
	QuarantineSHA256 string                             `json:"quarantine_sha256"`
}

func (i transitionAmbiguousDisposalIntent) validFor(c TransitionAmbiguousDisposalCommand) bool {
	return i.Version == 1 && c.Valid() && i.Command.SHA256() == c.SHA256() && i.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && checkpointPrelaunchBounded(i)
}

func verifyTransitionAmbiguousDisposalHistory(workspace string, r TransitionAmbiguousDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	id := r.Command.Retirement.Command.Execution.Request.Command.Identity.OperationID
	raw, err := readJournalMode(filepath.Join(workspace, "checkpoint-transition-ambiguous-disposals", id+".json"), true)
	if err != nil {
		return err
	}
	var intent transitionAmbiguousDisposalIntent
	if decode(raw, &intent) != nil || !intent.validFor(r.Command) {
		return ErrRecoveryRequired
	}
	raw, err = readJournalMode(filepath.Join(workspace, "checkpoint-transition-ambiguous-retirements", id+".json"), true)
	if err != nil {
		return err
	}
	var plan transitionAmbiguousPlan
	if decode(raw, &plan) != nil || snapshotHash(plan) != r.QuarantineSHA256 || snapshotHash(plan) != intent.QuarantineSHA256 || plan.Version != 1 || plan.Command.SHA256() != r.Command.Retirement.Command.SHA256() {
		return ErrRecoveryRequired
	}
	for _, family := range []string{"checkpoint-transition-ambiguous-quarantine", "persistent-disks"} {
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
	drain, found, err := readTransitionAmbiguousDrain(workspace, r.Command)
	if err != nil || !found || drain != r.Drain {
		return ErrRecoveryRequired
	}
	return persistentDeleteResourcesAbsent(id)
}

func readTransitionAmbiguousDrain(workspace string, c TransitionAmbiguousDisposalCommand) (TransitionAmbiguousDrain, bool, error) {
	var out TransitionAmbiguousDrain
	raw, err := readJournalMode(filepath.Join(workspace, "checkpoint-transition-ambiguous-disposals", c.Retirement.Command.Prepared.OperationID+".drained.json"), true)
	if os.IsNotExist(err) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	if decode(raw, &out) != nil || !out.ValidFor(c) {
		return TransitionAmbiguousDrain{}, false, ErrRecoveryRequired
	}
	return out, true, nil
}
