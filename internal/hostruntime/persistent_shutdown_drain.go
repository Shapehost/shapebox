package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// VerifyCompletedShutdownHistory recognizes only exact intent/request pairs
// whose same-owner stopped observation proves a completed graceful shutdown.
// Unknown or interrupted phases remain operator recovery cases.
//
// The checkpoint history is the owner's verified terminal history: a lineage
// that ended in a typed transition cleanup (checkpoint-transition-deletions)
// is verified by VerifyTransitionCleanedCheckpointHistory, every other one by
// VerifyCollectedCheckpointHistory. CKP-115: only the collected verifier was
// used, which refuses every transition record, so K.3's ordinary stop of the
// successor (its intent/request pair) made the drain refuse every
// transition-cleaned owner. The dispatch is the drain walk's (an ordinary
// resume cleanup beside a transition cleanup is refused there and here).
func VerifyCompletedShutdownHistory(ctx context.Context, workspace string) error {
	if ctx == nil {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	var checkpointHistory *CheckpointDrainHistory
	if _, err := os.Lstat(filepath.Join(workspace, "persistent-checkpoints")); err == nil {
		var history CheckpointDrainHistory
		_, transitionErr := os.Lstat(filepath.Join(workspace, "checkpoint-transition-deletions"))
		if transitionErr == nil {
			if _, ordinaryErr := os.Lstat(filepath.Join(workspace, "ordinary-resume-cleanups")); !os.IsNotExist(ordinaryErr) {
				return ErrRecoveryRequired
			}
			history, err = VerifyTransitionCleanedCheckpointHistory(ctx, workspace)
		} else if os.IsNotExist(transitionErr) {
			_, deletionErr := os.Lstat(filepath.Join(workspace, "checkpoint-deletions"))
			_, ordinaryErr := os.Lstat(filepath.Join(workspace, "ordinary-resume-cleanups"))
			if os.IsNotExist(deletionErr) && os.IsNotExist(ordinaryErr) {
				// CKP-105 S5a: settled suspend aborts alone are no
				// checkpoint history; the shutdown is an ordinary one (the
				// drain walk's dispatch).
				return verifyCompletedShutdownSettledSuspends(ctx, workspace)
			}
			history, err = VerifyCollectedCheckpointHistory(ctx, workspace)
		} else {
			return transitionErr
		}
		if err != nil {
			return err
		}
		checkpointHistory = &history
	} else if !os.IsNotExist(err) {
		return err
	}
	return verifyCompletedShutdownHistory(ctx, workspace, checkpointHistory)
}

func verifyCompletedShutdownSettledSuspends(ctx context.Context, workspace string) error {
	if err := VerifySettledSuspendHistory(ctx, workspace); err != nil {
		return err
	}
	return verifyCompletedShutdownHistory(ctx, workspace, nil)
}

// The supplied history is produced by full collected-graph verification above.
//
// SEC-90 slice 5c: the journal and the terminals are checked, listed and
// read below the workspace pinned once (persistent_shutdown_journal.go).
func verifyCompletedShutdownHistory(ctx context.Context, workspace string, checkpointHistory *CheckpointDrainHistory) error {
	root, e := pinShutdownDrainWorkspace(workspace)
	if e != nil {
		return e
	}
	defer root.Close()
	dir, e := openShutdownDrainJournal(root, persistentShutdownFamily)
	if e != nil {
		return e
	}
	defer dir.Close()
	names, e := listJournalAt(dir, persistentShutdownEntries+1)
	if e != nil {
		return e
	}
	if len(names) > persistentShutdownEntries {
		return ErrRecoveryRequired
	}
	phases := map[string]map[string]shutdownRecord{}
	for _, name := range names {
		if e = ctx.Err(); e != nil {
			return e
		}
		parts := strings.Split(name, ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "request") {
			return ErrRecoveryRequired
		}
		var record shutdownRecord
		if e = execReadAt(dir, name, &record); e != nil {
			return e
		}
		if record.Version != 1 || record.Phase != parts[1] {
			return ErrRecoveryRequired
		}
		if phases[parts[0]] == nil {
			phases[parts[0]] = map[string]shutdownRecord{}
		}
		phases[parts[0]][parts[1]] = record
	}
	if len(phases) > persistentShutdownStarts {
		return ErrRecoveryRequired
	}
	// Each terminal journal (the lifecycle journal, or the checkpoint
	// journal for a checkpoint-resumed start) is opened and checked below
	// the pinned workspace the first time a start needs it.
	var lifecycle, checkpoints *os.File
	defer func() {
		for _, d := range []*os.File{lifecycle, checkpoints} {
			if d != nil {
				d.Close()
			}
		}
	}()
	for id, records := range phases {
		if e = ctx.Err(); e != nil {
			return e
		}
		if len(records) != 2 {
			return ErrRecoveryRequired
		}
		resumed := false
		if checkpointHistory != nil {
			if _, ok := checkpointHistory.Operations[id]; !ok {
				return ErrRecoveryRequired
			}
			resumed = checkpointHistory.CheckpointResumed[id]
		}
		terminals, terminal := lifecycle, id+".stopped.json"
		if resumed {
			if checkpoints == nil {
				if checkpoints, e = openShutdownDrainJournal(root, checkpointJournalName); e != nil {
					return e
				}
			}
			terminals, terminal = checkpoints, id+".checkpoint-stopped.json"
		} else if lifecycle == nil {
			if lifecycle, e = openShutdownDrainJournal(root, persistentJournalName); e != nil {
				return e
			}
			terminals = lifecycle
		}
		var stopped PersistentStatus
		if e = execReadAt(terminals, terminal, &stopped); e != nil {
			return e
		}
		if !stopped.ValidObservation() || stopped.OperationID != id || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.Shutdown == nil || stopped.Shutdown.Outcome != "guest_shutdown_observed" {
			return ErrRecoveryRequired
		}
		if checkpointHistory != nil {
			op := checkpointHistory.Operations[id]
			if stopped.CommandSHA256 != op.CommandSHA256 || stopped.ProfileSHA256 != op.ProfileSHA256 || !stopped.StartedAt.Equal(op.StartedAt) || stopped.StoppedAt == nil || !stopped.StoppedAt.Equal(op.ExitedAt) {
				return ErrRecoveryRequired
			}
		}
		proof := stopped.Shutdown
		intent := ShutdownEvidence{Version: 1, StopOperationID: proof.StopOperationID, StartOperationID: id, StartCommandSHA256: proof.StartCommandSHA256, GuestBootID: proof.GuestBootID}
		request := intent
		request.AgentEpoch = proof.AgentEpoch
		request.RequestSHA256 = proof.RequestSHA256
		if !reflect.DeepEqual(records["intent"].Evidence, intent) || !reflect.DeepEqual(records["request"].Evidence, request) {
			return ErrRecoveryRequired
		}
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return e
		}
	}
	return ctx.Err()
}
