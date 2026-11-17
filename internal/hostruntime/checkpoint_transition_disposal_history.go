package hostruntime

import (
	"os"
	"path/filepath"
)

type transitionDisposalIntent struct {
	Version          int                       `json:"version"`
	Command          TransitionDisposalCommand `json:"command"`
	QuarantineSHA256 string                    `json:"quarantine_sha256"`
}

func (i transitionDisposalIntent) validFor(c TransitionDisposalCommand) bool {
	return i.Version == 1 && c.Valid() && i.Command.SHA256() == c.SHA256() && i.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && checkpointPrelaunchBounded(i)
}

func verifyTransitionDisposalHistory(workspace string, r TransitionDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	id := r.Command.Retirement.Command.Resume.Identity.OperationID
	raw, err := readJournalMode(filepath.Join(workspace, "checkpoint-transition-disposals", id+".json"), true)
	if err != nil {
		return err
	}
	var intent transitionDisposalIntent
	if decode(raw, &intent) != nil || !intent.validFor(r.Command) {
		return ErrRecoveryRequired
	}
	raw, err = readJournalMode(filepath.Join(workspace, "checkpoint-transition-retirements", id+".json"), true)
	if err != nil {
		return err
	}
	var plan transitionNeverPlan
	if decode(raw, &plan) != nil || snapshotHash(plan) != r.QuarantineSHA256 || snapshotHash(plan) != intent.QuarantineSHA256 || plan.Version != 1 || plan.Command.SHA256() != r.Command.Retirement.Command.SHA256() {
		return ErrRecoveryRequired
	}
	for _, family := range []string{"checkpoint-transition-quarantine", "persistent-disks"} {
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
