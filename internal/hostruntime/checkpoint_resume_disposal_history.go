package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"sort"
)

type resumeDisposalIntent struct {
	Version          int                             `json:"version"`
	Command          CheckpointResumeDisposalCommand `json:"command"`
	QuarantineSHA256 string                          `json:"quarantine_sha256"`
}

func (i resumeDisposalIntent) validFor(c CheckpointResumeDisposalCommand) bool {
	return i.Version == 1 && c.Valid() && i.Command.SHA256() == c.SHA256() && i.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && checkpointPrelaunchBounded(i)
}

func verifyResumeDisposalHistory(workspace string, r CheckpointResumeDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	id := r.Command.Retirement.Command.Resume.Identity.OperationID
	raw, err := readJournalMode(filepath.Join(workspace, "checkpoint-resume-disposals", id+".json"), true)
	if err != nil {
		return err
	}
	var intent resumeDisposalIntent
	if decode(raw, &intent) != nil || !intent.validFor(r.Command) {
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
	return nil
}
func checkpointOwnerDisposalRefs(g checkpointProjection, o checkpoint.Ownership) ([]checkpoint.ResumeRetirementDisposalReference, bool) {
	refs := make([]checkpoint.ResumeRetirementDisposalReference, 0, len(o.RetiredAttempts))
	for _, retired := range o.RetiredAttempts {
		result, legacy := g.resumeDisposed[retired.Resume.OperationID]
		typed, current := g.transitionPredecessorDisposed[retired.Resume.OperationID]
		if legacy && current {
			return nil, false
		}
		if legacy && result.Command.Retirement.StoreRetirement() == retired {
			refs = append(refs, result.StoreDisposal())
		} else if current && typed.Command.Retirement.StoreRetirement() == retired {
			refs = append(refs, typed.StoreDisposal())
		} else {
			return nil, false
		}
	}
	return refs, true
}
func checkpointAllDisposalRefs(g checkpointProjection) ([]checkpoint.ResumeRetirementDisposalReference, bool) {
	type item struct {
		id    string
		owner checkpoint.Ownership
	}
	owners := make([]item, 0, len(g.owners))
	for _, o := range g.owners {
		owners = append(owners, item{o.CheckpointID, o})
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].id < owners[j].id })
	var refs []checkpoint.ResumeRetirementDisposalReference
	for _, entry := range owners {
		current, ok := checkpointOwnerDisposalRefs(g, entry.owner)
		if !ok {
			return nil, false
		}
		refs = append(refs, current...)
	}
	return refs, true
}
