package hostruntime

import (
	"fmt"
	"os"
	"path/filepath"
)

type ordinaryDisposalPlan struct {
	Version   int                           `json:"version"`
	Command   OrdinaryResumeDisposalCommand `json:"command"`
	Objects   []resumeRetirementObject      `json:"objects"`
	Preserved []resumeRetirementObject      `json:"preserved"`
}

func (p ordinaryDisposalPlan) validFor(c OrdinaryResumeDisposalCommand) bool {
	return p.Version == 1 && c.Valid() && p.Command.SHA256() == c.SHA256() && len(p.Objects) > 0 && len(p.Objects) <= 128 && len(p.Preserved) > 0 && len(p.Preserved) <= 32 && checkpointPrelaunchBounded(p)
}
func verifyOrdinaryDisposalHistory(workspace string, r OrdinaryResumeDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	id := r.Command.Recovery.Command.Resume.Identity.OperationID
	raw, err := readJournalMode(filepath.Join(workspace, "ordinary-resume-disposals", id+".json"), true)
	if err != nil {
		return err
	}
	var plan ordinaryDisposalPlan
	if decode(raw, &plan) != nil || !plan.validFor(r.Command) || snapshotHash(plan) != r.QuarantineSHA256 {
		return ErrRecoveryRequired
	}
	executionRaw, err := readJournalMode(filepath.Join(workspace, "ordinary-resume-disposals", fmt.Sprintf("%s.execution-%02d.json", id, r.Preparation.Repair.Generation)), true)
	if err != nil {
		return err
	}
	var record struct {
		Version              int                             `json:"version"`
		Execution            OrdinaryResumeDisposalExecution `json:"execution"`
		PriorExecutionAbsent bool                            `json:"prior_execution_absent"`
	}
	if decode(executionRaw, &record) != nil || record.Version != 1 || !record.Execution.AcceptsResult(r) {
		return ErrRecoveryRequired
	}
	for _, family := range []string{"persistent-disks", "ordinary-resume-quarantine"} {
		parent := filepath.Join(workspace, family)
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
			return ErrRecoveryRequired
		}
		if _, err = os.Lstat(filepath.Join(parent, id)); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
