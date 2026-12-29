package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// settledSuspendForeignFamilies are the owner families a checkpoint lineage
// writes beyond the suspend journal, the capture staging and the store. A
// settled abort writes none of them (CKP-105 S3: the abort removes the capture
// staging and publishes nothing), so an owner whose history is settled aborts
// alone holds none.
var settledSuspendForeignFamilies = []string{
	"checkpoint-deletions", "checkpoint-cleanup-files", "checkpoint-collections", "checkpoint-network",
	"ordinary-resume-cleanups", "ordinary-resume-quarantine",
	"checkpoint-cold-recovery", "checkpoint-cold-contained-recovery", "checkpoint-cold-launch-recovery", "checkpoint-cold-disposal",
	"checkpoint-transition-deletions", "checkpoint-transition-collections", "checkpoint-transition-retirements", "checkpoint-transition-disposals",
	"checkpoint-transition-predecessor-disposals", "checkpoint-transition-ambiguous-retirements", "checkpoint-transition-ambiguous-disposals",
	"checkpoint-transition-quarantine", "checkpoint-transition-ambiguous-quarantine",
}

// SettledSuspendFamily reports a family the drain walk may skip for an owner
// whose checkpoint history VerifySettledSuspendHistory accepted: the journal of
// settled aborts, and the empty capture and store roots the failed suspend
// created.
func SettledSuspendFamily(name string) bool {
	switch name {
	case "persistent-checkpoints", "checkpoint-captures", "checkpoint-artifacts":
		return true
	}
	return false
}

// VerifySettledSuspendHistory is read-only terminal evidence (CKP-105 S5a,
// docs/design/checkpoint-post-pause-recovery.md §5 and §10.4) that an owner's
// whole checkpoint history is suspends that failed after their intent and were
// aborted back to running (S3), or whose R4 residue the platform operator
// disposed of (S5b: a dead owner that left service by delete). A settled
// abort's owner is an ordinary owner again: the
// lifecycle fence admits it (settledSuspendJournalKinds), so its stop, delete and
// shutdown records are the ordinary ones, and a caller that accepts this
// history judges its runtimes, routes and disks by the ordinary rules.
//
// It accepts exactly:
//   - a persistent-checkpoints journal of complete settled suspends (intent,
//     abort intent, abort receipt; or intent, disposal intent, disposal
//     receipt, with the abort intent a helper crash left) and nothing else,
//     validated by the live projection reader, bound to this owner;
//   - for each settled suspend, the jail snapshot outputs its abort or
//     disposal removed are absent;
//   - the capture staging and store roots, when present, empty: nothing was
//     published and no capture remains;
//   - no other checkpoint family.
//
// Anything else refuses; a lineage that also published goes to the collected,
// ordinary-cleaned or transition-cleaned verifier, whose projection reads the
// settled records beside it.
func VerifySettledSuspendHistory(ctx context.Context, workspace string) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := trusted(workspace, true); err != nil {
		return err
	}
	owner := filepath.Base(workspace)
	if !operationPattern.MatchString(owner) {
		return ErrRecoveryRequired
	}
	j, err := openCheckpointJournal(workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	if _, err = j.trusted(); err != nil {
		return err
	}
	names, err := j.names(checkpointLifecycleFenceNames)
	if err != nil || len(names) == 0 || len(names) > checkpointLifecycleFenceNames {
		return ErrRecoveryRequired
	}
	// The projection binds every record to one profile and shape; take them
	// from one intent and let the projection refuse any record that differs.
	var first SuspendCommand
	found := false
	for _, name := range names {
		if strings.HasSuffix(name, suspendIntentSuffix) {
			raw, err := j.readFile(name, true)
			if err != nil || decode(raw, &first) != nil || !first.Valid() {
				return ErrRecoveryRequired
			}
			found = true
			break
		}
	}
	if !found {
		return ErrRecoveryRequired
	}
	// Barrier the initial intent and read the full settled projection
	// through that same journal descriptor.
	if err := j.sync(); err != nil {
		return err
	}
	g, err := legacyCheckpointProjection(readCheckpointAccountingProjectionIn(ctx, j, workspace, first.Source.ProfileSHA256, first.Resources, nil, settledSuspendsOnly))
	if err != nil {
		return err
	}
	// present is false exactly when every journal name is one of a settled
	// suspend's (checkpoint_projection.go).
	if g.present || len(g.settledSuspends) == 0 || g.settledNames != len(names) || len(g.suspends) != 0 || len(g.suspendAborted)+len(g.suspendFailed) != len(g.settledSuspends) || len(g.suspendDisposals) != len(g.suspendFailed) {
		return ErrRecoveryRequired
	}
	for id, s := range g.settledSuspends {
		if s.Source.DiskOwnerOperationID != owner || s.ColdOrigin != nil {
			return ErrRecoveryRequired
		}
		if r, aborted := g.suspendAborted[id]; aborted {
			if r.Runtime.OperationID != s.Source.StartOperationID {
				return ErrRecoveryRequired
			}
		} else if _, failed := g.suspendFailed[id]; !failed {
			return ErrRecoveryRequired
		} else if c, intent := g.suspendAborts[id]; intent && c.Suspend().SHA256() != s.SHA256() {
			// CKP-105 S5b: an abort intent beside a settled failure is the
			// one a helper crash left without its receipt.
			return ErrRecoveryRequired
		}
		if !settledSuspendOutputsAbsent(j.root, s) {
			return ErrRecoveryRequired
		}
	}
	for _, name := range []string{"checkpoint-captures", "checkpoint-artifacts"} {
		if !settledSuspendFamilyEmpty(j.root, name) {
			return ErrRecoveryRequired
		}
	}
	return ctx.Err()
}

func settledSuspendOutputsAbsent(root *os.File, s SuspendCommand) bool {
	start := s.Source.StartOperationID
	jail, err := openJournalBeneath(root, filepath.Join("persistent-disks", start, "jails", "firecracker", start, "root"))
	if err != nil {
		return os.IsNotExist(err)
	}
	defer jail.Close()
	for _, name := range []string{"checkpoint-" + s.CheckpointID + "-memory.bin", "checkpoint-" + s.CheckpointID + "-state.bin"} {
		if _, err := lstatJournalAt(jail, name); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func settledSuspendFamilyEmpty(root *os.File, name string) bool {
	dir, err := openJournalBeneath(root, name)
	if err != nil {
		return os.IsNotExist(err)
	}
	defer dir.Close()
	st, err := journalStat(dir)
	if err != nil || !journalTrustedDirectory(st) {
		return false
	}
	names, err := listJournalAt(dir, 1)
	return err == nil && len(names) == 0
}
