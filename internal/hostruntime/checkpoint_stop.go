package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"reflect"
	"time"
)

type checkpointStopIntent struct {
	Version         int                        `json:"version"`
	StopOperationID string                     `json:"stop_operation_id"`
	Runtime         checkpoint.RuntimeIdentity `json:"runtime"`
}

func checkpointStoppedMatches(stopped PersistentStatus, r ResumeResult) bool {
	if !stopped.ValidObservation() || stopped.State != "stopped" || stopped.Shutdown == nil || !stopped.Shutdown.validFor(stopped) {
		return false
	}
	candidate := stopped
	candidate.State = "running"
	candidate.StoppedAt = nil
	candidate.Shutdown = nil
	candidate.Evidence.CleanupVerified = false
	return reflect.DeepEqual(candidate, r.Status)
}

// The caller holds m.mu and has verified ordinary stop authority. This path
// records a checkpoint exit and terminal status without a cold-start journal.
func (m *PersistentManager) stopCheckpointAuthorizedLocked(ctx context.Context, id, hash, stopID string) (PersistentStatus, error) {
	// SEC-90 slice 3: both projections are read below the journal the stop
	// intent, the exit and the stopped status are then written below.
	j, graphErr := openCheckpointJournal(m.p.Workspace)
	if graphErr != nil {
		return PersistentStatus{}, graphErr
	}
	defer j.Close()
	graph, graphErr := readCheckpointAccountingProjectionJ(ctx, j, m.p)
	if graphErr != nil {
		return PersistentStatus{}, graphErr
	}
	if _, transition := graph.transitionResumes[id]; transition {
		return m.stopTransitionAuthorizedLocked(ctx, j, id, hash, stopID)
	}

	var zero PersistentStatus
	if e := ctx.Err(); e != nil {
		return zero, e
	}
	g, e := readCheckpointSuccessorProjectionJ(ctx, j, m.p)
	if e != nil {
		return zero, e
	}
	if !operationPattern.MatchString(id) || !operationPattern.MatchString(stopID) || id == stopID || !digestPattern.MatchString(hash) {
		return zero, ErrInvalid
	}
	r, ok := g.resumed[id]
	if !ok || r.Command.SHA256() != hash {
		return zero, ErrProfileConflict
	}
	if prior, ok := g.stopped[id]; ok {
		if prior.Shutdown.StopOperationID != stopID {
			return zero, ErrProfileConflict
		}
		return prior, nil
	}
	if m.closed || m.session == nil || m.lock == nil || m.active.OperationID != id || m.active.CommandSHA256 != hash || m.active.State != "running" {
		return zero, ErrRecoveryRequired
	}
	backend, ok := m.session.(shutdownBackend)
	if !ok {
		return zero, ErrRecoveryRequired
	}
	identityBackend, ok := m.session.(persistentCheckpointBackend)
	if !ok {
		return zero, ErrRecoveryRequired
	}
	identity, e := identityBackend.CheckpointRuntimeIdentity(ctx)
	if e != nil || identity != r.Runtime {
		return zero, ErrRecoveryRequired
	}
	intent := checkpointStopIntent{Version: 1, StopOperationID: stopID, Runtime: identity}
	if raw, err := j.read(id+".checkpoint-stop-intent.json", true); err == nil {
		var old checkpointStopIntent
		if decode(raw, &old) != nil || old != intent {
			return zero, ErrProfileConflict
		}
	} else if !os.IsNotExist(err) {
		return zero, err
	} else if err = j.write(id+".checkpoint-stop-intent.json", intent); err != nil {
		return zero, err
	}
	if e = m.cancelGuestExec(); e != nil {
		return zero, e
	}
	evidence := ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: id, StartCommandSHA256: hash, GuestBootID: m.active.GuestBootID}
	if e = m.recordShutdown("intent", evidence); e != nil {
		return zero, e
	}
	shutdown, e := backend.Shutdown(ctx, evidence, m.recordShutdown)
	if e != nil {
		return zero, e
	}
	if !shutdown.validFor(m.active) {
		return zero, ErrRecoveryRequired
	}
	if e = m.session.Stop(); e != nil {
		return zero, e
	}
	exited := time.Now().UTC()
	proof := checkpoint.ExitProof{Runtime: identity, ExitedAt: exited}
	proof.ReceiptSHA256 = snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{r.Command.ManifestSHA256, identity, exited})
	store, e := m.openOwnedCheckpointStore()
	if e != nil {
		return zero, e
	}
	defer store.Close()
	if _, e = store.RecordResumeExit(ctx, r.Command.Manifest.CheckpointID, r.Command.ManifestSHA256, r.Command.ResumeIdentity(), proof); e != nil {
		return zero, e
	}
	if e = j.write(id+".resume-exited.json", proof); e != nil {
		return zero, e
	}
	status := r.Status
	status.State = "stopped"
	status.StoppedAt = &exited
	status.Evidence.CleanupVerified = true
	status.Shutdown = &shutdown
	if !checkpointStoppedMatches(status, r) {
		return zero, ErrRecoveryRequired
	}
	if e = j.write(id+".checkpoint-stopped.json", status); e != nil {
		return zero, e
	}
	m.session = nil
	m.active = status
	return status, nil
}
