package hostruntime

import (
	"context"
	"io"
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
func verifyCompletedShutdownHistory(ctx context.Context, workspace string, checkpointHistory *CheckpointDrainHistory) error {
	dir := filepath.Join(workspace, "persistent-shutdown")
	if e := trusted(dir, true); e != nil {
		return e
	}
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	entries, e := f.ReadDir(2049)
	f.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 2048 {
		return ErrRecoveryRequired
	}
	phases := map[string]map[string]shutdownRecord{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return e
		}
		parts := strings.Split(entry.Name(), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "request") {
			return ErrRecoveryRequired
		}
		var record shutdownRecord
		if e = execRead(filepath.Join(dir, entry.Name()), &record); e != nil {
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
	if len(phases) > 1024 {
		return ErrRecoveryRequired
	}
	for id, records := range phases {
		if e = ctx.Err(); e != nil {
			return e
		}
		if len(records) != 2 {
			return ErrRecoveryRequired
		}
		terminal := filepath.Join(workspace, "persistent", id+".stopped.json")
		if checkpointHistory != nil {
			if _, ok := checkpointHistory.Operations[id]; !ok {
				return ErrRecoveryRequired
			}
			if checkpointHistory.CheckpointResumed[id] {
				terminal = filepath.Join(workspace, "persistent-checkpoints", id+".checkpoint-stopped.json")
			}
		}
		if e = trusted(filepath.Dir(terminal), true); e != nil {
			return e
		}
		var stopped PersistentStatus
		if e = execRead(terminal, &stopped); e != nil {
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
