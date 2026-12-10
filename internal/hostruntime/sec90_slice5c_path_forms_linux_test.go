//go:build linux

package hostruntime

// SEC-90 slice 5c: the base's path forms of the shutdown journal's
// operations (persistent_shutdown.go and persistent_shutdown_drain.go before
// the slice), kept only to compare durable traces and reader answers
// (TestSEC90Slice5cBarriersMatchPathForms, TestSEC90Slice5cReaderEdges) and
// as the mutation baseline. Only the names changed (methods became functions
// of the manager), and the calls between them name the path forms (the
// lifecycle journal's stop is slice 5b's path form).

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

func sec90PathRecordShutdown(m *PersistentManager, phase string, evidence ShutdownEvidence) error {
	if phase != "intent" && phase != "request" && phase != "fallback" {
		return ErrInvalid
	}
	dir := filepath.Join(m.p.Workspace, "persistent-shutdown")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return ErrRecoveryRequired
	}
	if e = syncDir(m.p.Workspace); e != nil {
		return e
	}
	record := shutdownRecord{Version: 1, Phase: phase, Evidence: evidence}
	name := evidence.StartOperationID + "." + phase + ".json"
	if raw, e := readJournalMode(filepath.Join(dir, name), true); e == nil {
		var prior shutdownRecord
		if decode(raw, &prior) != nil || !reflect.DeepEqual(prior, record) {
			return ErrRecoveryRequired
		}
		return nil
	} else if !os.IsNotExist(e) {
		return e
	}
	return writeExclusive(dir, name, record)
}

// sec90PathStopAuthorized is StopAuthorized with the path forms of the
// shutdown record, the history and the stop.
func sec90PathStopAuthorized(m *PersistentManager, ctx context.Context, id, commandSHA, stopID string) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkpointLifecycleFence(m.p.Workspace); err != nil {
		return m.stopCheckpointAuthorizedLocked(ctx, id, commandSHA, stopID)
	}
	if e := ctx.Err(); e != nil {
		return PersistentStatus{}, e
	}
	if !operationPattern.MatchString(id) || !operationPattern.MatchString(stopID) || stopID == id || !digestPattern.MatchString(commandSHA) {
		return PersistentStatus{}, ErrInvalid
	}
	if m.session == nil {
		lock, e := persistentProfileLock(m.p)
		if e != nil {
			return PersistentStatus{}, e
		}
		defer lock.Close()
		records, e := sec90PathHistoryForRecovery(m, "")
		if e != nil {
			return PersistentStatus{}, e
		}
		prior, ok := records[id]
		if !ok {
			return PersistentStatus{}, ErrNotFound
		}
		if prior.CommandSHA256 != commandSHA {
			return PersistentStatus{}, ErrProfileConflict
		}
		if prior.Shutdown != nil && prior.Shutdown.StopOperationID != stopID {
			return PersistentStatus{}, ErrProfileConflict
		}
		return prior, nil
	}
	if m.active.OperationID != id || m.active.CommandSHA256 != commandSHA || !m.active.StartedSuccessfully() {
		return PersistentStatus{}, ErrProfileConflict
	}
	if e := m.cancelGuestExec(); e != nil {
		return m.active, e
	}
	record := func(phase string, e ShutdownEvidence) error { return sec90PathRecordShutdown(m, phase, e) }
	evidence := ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: id, StartCommandSHA256: commandSHA, GuestBootID: m.active.GuestBootID}
	if e := record("intent", evidence); e != nil {
		return m.active, e
	}
	backend, ok := m.session.(shutdownBackend)
	if !ok {
		return m.active, ErrRecoveryRequired
	}
	result, e := backend.Shutdown(ctx, evidence, record)
	if e != nil {
		return m.active, e
	}
	if !result.validFor(m.active) {
		return m.active, ErrRecoveryRequired
	}
	m.active.Shutdown = &result
	if e = sec90PathStopLocked(m); e != nil {
		return m.active, e
	}
	return m.active, nil
}

func sec90PathVerifyCompletedShutdownHistory(ctx context.Context, workspace string, checkpointHistory *CheckpointDrainHistory) error {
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
