package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"os"
	"reflect"
)

// ErrPersistentSourceTimeout identifies a deadline during post-exit disk
// verification. It says nothing about the integrity of either source or
// whether cleanup completed. It is distinct from a caller timeout.
var ErrPersistentSourceTimeout = errors.New("persistent source image verification timed out")

// ShutdownEvidence distinguishes a guest poweroff from host resource cleanup.
// Guest acknowledgement and process exit never establish filesystem cleanliness
// on their own. Historical statuses omit this additive evidence entirely.
type ShutdownEvidence struct {
	Version            int                      `json:"version"`
	StopOperationID    string                   `json:"stop_operation_id"`
	StartOperationID   string                   `json:"start_operation_id"`
	StartCommandSHA256 string                   `json:"start_command_sha256"`
	GuestBootID        string                   `json:"guest_boot_id"`
	AgentEpoch         string                   `json:"agent_epoch,omitempty"`
	RequestSHA256      string                   `json:"request_sha256,omitempty"`
	GuestAccepted      bool                     `json:"guest_accepted"`
	GuestDrained       bool                     `json:"guest_drained"`
	GuestSynced        bool                     `json:"guest_synced"`
	ProcessExited      bool                     `json:"process_exited"`
	ExitCode           *int                     `json:"exit_code,omitempty"`
	Outcome            string                   `json:"outcome"`
	Forced             bool                     `json:"forced"`
	RootFilesystem     *FilesystemCleanEvidence `json:"root_filesystem,omitempty"`
	DataFilesystem     *FilesystemCleanEvidence `json:"data_filesystem,omitempty"`
}

func (e ShutdownEvidence) validFor(s PersistentStatus) bool {
	if e.Version != 1 || !operationPattern.MatchString(e.StopOperationID) || e.StopOperationID == e.StartOperationID || e.StartOperationID != s.OperationID || e.StartCommandSHA256 != s.CommandSHA256 || e.GuestBootID != s.GuestBootID || !bootIDPattern.MatchString(e.GuestBootID) || !e.ProcessExited {
		return false
	}
	if e.AgentEpoch != "" && !operationPattern.MatchString(e.AgentEpoch) {
		return false
	}
	if e.RequestSHA256 == "" && e.AgentEpoch != "" {
		return false
	}
	if e.RequestSHA256 != "" && (!digestPattern.MatchString(e.RequestSHA256) || e.AgentEpoch == "") {
		return false
	}
	if e.RequestSHA256 != "" {
		q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: e.StopOperationID, StartOperationID: e.StartOperationID, StartCommandSHA256: e.StartCommandSHA256, GuestBootID: e.GuestBootID, AgentEpoch: e.AgentEpoch}
		if !q.Valid() || q.SHA256() != e.RequestSHA256 {
			return false
		}
	}
	if (e.GuestAccepted || e.GuestDrained || e.GuestSynced) && e.RequestSHA256 == "" {
		return false
	}
	if e.GuestDrained && !e.GuestAccepted || e.GuestSynced && !e.GuestDrained {
		return false
	}
	if (e.RootFilesystem == nil) != (e.DataFilesystem == nil) {
		return false
	}
	if e.RootFilesystem != nil && (e.Outcome != "guest_shutdown_observed" || !e.RootFilesystem.Valid() || !e.DataFilesystem.Valid()) {
		return false
	}
	if e.RootFilesystem != nil {
		maximum := effectiveRuntimeProfile(s.RuntimeProfile).DiskMiB << 20
		if e.RootFilesystem.FilesystemBytes > maximum || e.DataFilesystem.FilesystemBytes > maximum-e.RootFilesystem.FilesystemBytes {
			return false
		}
	}

	switch e.Outcome {
	case "guest_shutdown_observed":
		return !e.Forced && e.GuestAccepted && e.GuestDrained && e.GuestSynced && e.ExitCode != nil && *e.ExitCode == 0
	case "forced_termination":
		return e.Forced
	case "unconfirmed_exit":
		return !e.Forced && e.RootFilesystem == nil
	default:
		return false
	}
}

type shutdownBackend interface {
	Shutdown(context.Context, ShutdownEvidence, func(string, ShutdownEvidence) error) (ShutdownEvidence, error)
}
type shutdownRecord struct {
	Version  int              `json:"version"`
	Phase    string           `json:"phase"`
	Evidence ShutdownEvidence `json:"evidence"`
}

func (m *PersistentManager) recordShutdown(phase string, evidence ShutdownEvidence) error {
	if phase != "intent" && phase != "request" && phase != "fallback" {
		return ErrInvalid
	}
	// SEC-90 slice 5c: the record is read and created below the shutdown
	// journal opened beneath the workspace the owner lock holds
	// (persistent_shutdown_journal.go).
	dir, e := m.shutdownJournal()
	if e != nil {
		return e
	}
	defer dir.Close()
	record := shutdownRecord{Version: 1, Phase: phase, Evidence: evidence}
	name := evidence.StartOperationID + "." + phase + ".json"
	if raw, e := readJournalModeAt(dir, name, true); e == nil {
		var prior shutdownRecord
		if decode(raw, &prior) != nil || !reflect.DeepEqual(prior, record) {
			return ErrRecoveryRequired
		}
		return nil
	} else if !os.IsNotExist(e) {
		return e
	}
	return writeExclusiveAt(dir, name, record)
}

// StopAuthorized is entered only after the helper verifies an exact signed stop
// grant. It does not reuse start authority or require current Ready generation.
func (m *PersistentManager) StopAuthorized(ctx context.Context, id, commandSHA, stopID string) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unfinishedShutdown {
		return PersistentStatus{}, ErrRecoveryRequired
	}
	// Only the fence's checkpoint ownership selects the checkpoint stop
	// (CKP-121). Any other refusal fails closed with the fence's error, as
	// Start, Stop and Restart do.
	if owned, err := checkpointStopFence(m.p.Workspace); owned {
		return m.stopCheckpointAuthorizedLocked(ctx, id, commandSHA, stopID)
	} else if err != nil {
		return PersistentStatus{}, err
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
		// SEC-90 slice 5c: the history is read below the workspace this
		// lock holds, not one pinned again by path.
		records, e := m.historyLocked(lock, "")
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
	// Guest calls can take seconds to drain. Honor cancellation here,
	// before starting publication. Once publication starts, even a failed
	// write may have left an intent and must retain the recovery fence.
	if e := ctx.Err(); e != nil {
		return m.active, e
	}
	evidence := ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: id, StartCommandSHA256: commandSHA, GuestBootID: m.active.GuestBootID}
	// The intent can be visible even when its write or sync fails.
	// Fence generic cleanup before publication starts. Only a verified
	// shutdown result can release the fence.
	m.unfinishedShutdown = true
	if e := m.recordShutdown("intent", evidence); e != nil {
		return m.active, e
	}
	backend, ok := m.session.(shutdownBackend)
	if !ok {
		return m.active, ErrRecoveryRequired
	}
	result, e := m.shutdownOriginalLocked(ctx, backend, evidence, nil)
	if e != nil {
		return m.active, e
	}
	if result.StopOperationID != stopID || !result.validFor(m.active) {
		return m.active, ErrRecoveryRequired
	}
	// Recheck the ordinary lifecycle fence after the blocking shutdown.
	// Never switch to a checkpoint stop or repeat guest shutdown here.
	if e = checkpointLifecycleFence(m.p.Workspace); e != nil {
		return PersistentStatus{}, e
	}
	if e = m.publishStopLocked(&result); e != nil {
		return PersistentStatus{}, e
	}
	return m.active, nil
}
func (f *PersistentFleet) StopAuthorized(ctx context.Context, id, hash, stopID string) (PersistentStatus, error) {
	f.mu.Lock()
	m, entry, e := f.lookup(id)
	if e != nil {
		f.mu.Unlock()
		return PersistentStatus{}, e
	}
	if f.checkpointActivities[entry.Owner] != nil {
		f.mu.Unlock()
		return PersistentStatus{}, ErrBusy
	}
	if entry.CommandSHA256 != hash {
		f.mu.Unlock()
		return PersistentStatus{}, ErrProfileConflict
	}
	// Only a checkpoint-owned workspace takes the checkpoint activity; any
	// other fence refusal reaches the manager, which re-runs the fence and
	// fails closed with its error.
	if owned, _ := checkpointStopFence(m.p.Workspace); owned {
		work, done, err := f.beginCheckpointLocked(ctx, entry.Owner)
		f.mu.Unlock()
		if err != nil {
			return PersistentStatus{}, err
		}
		defer done()
		return m.StopAuthorized(work, id, hash, stopID)
	}
	defer f.mu.Unlock()
	defer f.releaseIdle()
	return m.StopAuthorized(ctx, id, hash, stopID)
}

// Only the original backend return can supply a timeout observation. Keep
// its exact error and evidence together under m.mu, before any cleanup.
// The public stop path does not request a verification challenge.
func (m *PersistentManager) shutdownOriginalLocked(ctx context.Context, backend shutdownBackend, intent ShutdownEvidence, timeout func(shutdownBackend, ShutdownEvidence, error)) (ShutdownEvidence, error) {
	result, err := backend.Shutdown(ctx, intent, m.recordShutdown)
	if timeout != nil && err == ErrPersistentSourceTimeout && ctx.Err() == nil {
		timeout(backend, result, err)
	}
	return result, err
}

func shutdownIntentEvidence(s ShutdownEvidence) ShutdownEvidence {
	return ShutdownEvidence{Version: s.Version, StopOperationID: s.StopOperationID, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, GuestBootID: s.GuestBootID}
}

func shutdownRequestEvidence(s ShutdownEvidence) ShutdownEvidence {
	e := shutdownIntentEvidence(s)
	e.AgentEpoch = s.AgentEpoch
	e.RequestSHA256 = s.RequestSHA256
	return e
}

func shutdownFallbackEvidence(s ShutdownEvidence) ShutdownEvidence {
	e := s
	e.Outcome = "unconfirmed_exit"
	e.ProcessExited = false
	e.ExitCode = nil
	e.Forced = false
	return e
}

// Project a validated terminal observation back to the phases that
// had to be durable before the guest request and forced cleanup.
func shutdownPhases(final ShutdownEvidence, fallback bool) map[string]ShutdownEvidence {
	want := map[string]ShutdownEvidence{"intent": shutdownIntentEvidence(final)}
	if final.RequestSHA256 != "" {
		want["request"] = shutdownRequestEvidence(final)
	}
	if final.Outcome == "forced_termination" || final.Outcome == "unconfirmed_exit" && fallback {
		want["fallback"] = shutdownFallbackEvidence(final)
	}
	return want
}
