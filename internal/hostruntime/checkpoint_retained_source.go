package hostruntime

import (
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// exitedCheckpointSource is implemented by a backend whose exact owned source
// process Suspend's CheckpointExit proved gone. ok is false otherwise.
type exitedCheckpointSource interface {
	checkpointSourceExit() (identity checkpoint.RuntimeIdentity, ok bool)
}

// retainedExitedSourceLocked reports whether m.session is only what Suspend
// leaves in the helper that suspended this checkpoint's source: the source
// session whose process exit was proven and durably recorded, with the manager
// still in the "suspended" state for exactly that source start. Such a session
// owns no process, so it is not fleet activity for the checkpoint's own
// never-launched recovery. Any live, foreign, or unproven session is.
// Checkpoint cleanup and checkpointAbortLock already treat it as stopped.
//
// Callers hold m.mu.
func (m *PersistentManager) retainedExitedSourceLocked(manifest checkpoint.Manifest, manifestSHA256 string) bool {
	if m.session == nil || manifest.SHA256() != manifestSHA256 {
		return false
	}
	s := manifest.Source
	if m.active.State != "suspended" || m.active.OperationID != s.StartOperationID || m.active.CommandSHA256 != s.StartCommandSHA256 || m.active.GuestBootID != s.GuestBootID {
		return false
	}
	b, ok := m.session.(exitedCheckpointSource)
	if !ok {
		return false
	}
	exit, ok := b.checkpointSourceExit()
	if !ok {
		return false
	}
	// The suspend receipt binds the proven exit to this source start.
	raw, err := readJournalMode(filepath.Join(m.p.Workspace, "persistent-checkpoints", s.SuspendOperationID+".suspended.json"), true)
	var r SuspendResult
	if err != nil || decode(raw, &r) != nil || !r.ValidFor(r.Command) || r.Manifest.SHA256() != manifestSHA256 || r.SourceExit.Runtime != exit {
		return false
	}
	return true
}

// releaseRetainedExitedSourceLocked drops the retained exited source session
// before an operation that consumes this checkpoint's never-launched state
// mutates anything, as checkpoint cleanup does: after it the manager holds what
// a restarted helper holds (workspace lock, no session, suspended source).
// Stop of a session whose process is already gone releases no process.
func (m *PersistentManager) releaseRetainedExitedSourceLocked(manifest checkpoint.Manifest, manifestSHA256 string) error {
	if m.session == nil {
		return nil
	}
	if !m.retainedExitedSourceLocked(manifest, manifestSHA256) {
		return ErrRecoveryRequired
	}
	if err := m.session.Stop(); err != nil {
		return err
	}
	m.session = nil
	return nil
}
