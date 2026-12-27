//go:build linux

package hostruntime

import (
	"context"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// Only the managed, originally launched session can initiate guest shutdown.
// The backend returns success only after runtime cleanup and retained disk sync.
type damageShutdownBackend interface {
	shutdownDamage(context.Context, ShutdownEvidence, func(string, ShutdownEvidence) error) (ShutdownEvidence, error)
}

func (p heldDamageProcess) shutdownDamage(ctx context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	return p.session.Shutdown(ctx, e, record)
}

type damageStopCall struct {
	id     string
	grant  executiongrant.Grant
	trust  func() damageGrantTrust
	status PersistentStatus
}

func (s *damageStopCall) verify(ctx context.Context, r CheckpointDamageRecoveryResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.trust == nil || !operationPattern.MatchString(s.id) || s.id == r.Status.OperationID {
		return ErrInvalid
	}
	t := s.trust()
	if t.node != r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID || t.generation != r.Command.Candidate.Identity.NodeGenerationSHA256 {
		return executiongrant.ErrInvalid
	}
	return executiongrant.VerifyStopFor(t.public, s.grant, r.Status.CommandSHA256, t.node, t.generation, r.Status.OperationID, s.id, time.Now().UTC())
}

func (f *PersistentFleet) stopDamageRuntime(ctx context.Context, r CheckpointDamageRecoveryResult, id string, g executiongrant.Grant, trust func() damageGrantTrust) (PersistentStatus, error) {
	digest := r.SHA256()
	if digest == "" {
		return PersistentStatus{}, ErrInvalid
	}
	s := &damageStopCall{id: id, grant: g, trust: trust}
	if err := s.verify(ctx, r); err != nil {
		return PersistentStatus{}, err
	}
	if _, err := f.observeHeldDamage(ctx, r.Status.OperationID, r.Status.CommandSHA256, digest, s); err != nil {
		return PersistentStatus{}, err
	}
	return s.status, nil
}

// Set before the first write. Even an intact terminal record cannot replace
// the in-memory confirmation that all file and directory syncs succeeded.
type damageStopHistory struct {
	id       string
	pins     map[string]damageRecordPin
	complete bool
	exited   bool
	disks    *[2]damageStoppedDisk
}

// Running guests may write either disk. After verified backend exit, bind
// the first stable pair to this manager and never refresh it on replay.
type damageStoppedDisk struct {
	device, inode     uint64
	size              int64
	modified, changed unix.Timespec
}

func stoppedDamageDisk(st unix.Stat_t) damageStoppedDisk {
	return damageStoppedDisk{uint64(st.Dev), st.Ino, st.Size, st.Mtim, st.Ctim}
}

func (h *damageStopHistory) verifyDisks(pins [2]coldDiskPin) error {
	if !h.exited {
		return ErrRecoveryRequired
	}
	var pair [2]damageStoppedDisk
	for i, pin := range pins {
		st, err := journalStat(pin.file)
		if err != nil || stoppedDamageDisk(st) != stoppedDamageDisk(pin.stat) {
			return ErrRecoveryRequired
		}
		pair[i] = stoppedDamageDisk(st)
	}
	if h.disks == nil && !h.complete {
		h.disks = &pair
	}
	if h.disks == nil || *h.disks != pair {
		return ErrRecoveryRequired
	}
	return nil
}

type damageStopRecord struct {
	Version  int              `json:"version"`
	Startup  string           `json:"startup_sha256"`
	Witness  damageRecordPin  `json:"witness"`
	Phase    string           `json:"phase"`
	Evidence ShutdownEvidence `json:"evidence"`
}

func (h *damageStopHistory) verifyPins(dir *os.File) error {
	for phase, pin := range h.pins {
		if _, got, e := readDamageRecord(dir, "stop-"+phase+".json"); e != nil || !pin.valid() || got != pin {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Reconstruct the expected phase records from the terminal observation.
// A missing request or fallback must never earn guest-confirmed provenance.
func (m *damageRuntimeManager) terminalDamageStop(dir *os.File, r CheckpointDamageRecoveryResult) (PersistentStatus, error) {
	var zero, v PersistentStatus
	h := m.stop
	raw, pin, err := readDamageRecord(dir, "stop-completed.json")
	if err != nil || pin != h.pins["completed"] || decode(raw, &v) != nil || snapshotHash(v) != pin.SHA256 || v.State != "stopped" || v.Shutdown == nil || v.Shutdown.StopOperationID != h.id || !r.MatchesRuntimeObservation(v) || r.SHA256() != m.startup {
		return zero, ErrRecoveryRequired
	}
	if !m.damageStopPhasesMatch(dir, *v.Shutdown) {
		return zero, ErrRecoveryRequired
	}
	return v, nil
}

func (m *damageRuntimeManager) damageStopPhasesMatch(dir *os.File, final ShutdownEvidence) bool {
	h := m.stop
	_, fallback := h.pins["fallback"]
	want := shutdownPhases(final, fallback)
	count := len(h.pins)
	if _, ok := h.pins["completed"]; ok {
		count--
	}
	if count != len(want) || h.verifyPins(dir) != nil {
		return false
	}
	for phase, e := range want {
		record := damageStopRecord{1, m.startup, m.child.witness, phase, e}
		if h.pins[phase].SHA256 != snapshotHash(record) {
			return false
		}
	}
	return true
}

func (m *damageRuntimeManager) shutdownHeldDamage(ctx context.Context, root *os.File, r CheckpointDamageRecoveryResult, s *damageStopCall, check func(context.Context) error) error {
	dir, err := openPrivateJournalBeneath(root, damageAllocationJournal)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = s.verify(ctx, r); err != nil {
		return err
	}
	if m.stop != nil {
		if !m.stop.complete || m.stop.id != s.id || !m.stop.exited || m.stop.disks == nil {
			return ErrRecoveryRequired
		}
		s.status, err = m.terminalDamageStop(dir, r)
		if err != nil {
			return err
		}
		if err = check(ctx); err != nil {
			return err
		}
		if sameJournalEntry(root, damageAllocationJournal, dir) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	backend, ok := m.child.damageBootChild.(damageShutdownBackend)
	if !ok {
		return ErrRecoveryRequired
	}
	h := &damageStopHistory{id: s.id, pins: make(map[string]damageRecordPin)}
	intent := ShutdownEvidence{Version: 1, StopOperationID: s.id, StartOperationID: r.Status.OperationID, StartCommandSHA256: r.Status.CommandSHA256, GuestBootID: r.Status.GuestBootID}
	record := func(phase string, e ShutdownEvidence) error {
		if phase != "intent" && phase != "request" && phase != "fallback" || shutdownIntentEvidence(e) != intent || sameJournalEntry(root, damageAllocationJournal, dir) != nil || h.verifyPins(dir) != nil {
			return ErrRecoveryRequired
		}
		pin, err := writeDamagePin(dir, "stop-"+phase+".json", damageStopRecord{1, m.startup, m.child.witness, phase, e})
		if err != nil {
			return err
		}
		if sameJournalEntry(root, damageAllocationJournal, dir) != nil {
			return ErrRecoveryRequired
		}
		h.pins[phase] = pin
		return h.verifyPins(dir)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	m.stop = h
	if err = record("intent", intent); err != nil {
		return err
	}
	if err = check(ctx); err != nil {
		return err
	}
	if err = s.verify(ctx, r); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	final, err := backend.shutdownDamage(ctx, intent, record)
	if err != nil {
		return err
	}
	ended := time.Now().UTC()
	v := r.Status
	v.State, v.StoppedAt, v.Evidence.CleanupVerified, v.Shutdown = "stopped", &ended, true, &final
	if final.StopOperationID != s.id || !r.MatchesRuntimeObservation(v) {
		return ErrRecoveryRequired
	}
	h.exited = true
	commit, cancel := afterReceiptContext(ctx)
	defer cancel()
	if err = check(commit); err != nil {
		return err
	}
	if h.disks == nil || sameJournalEntry(root, damageAllocationJournal, dir) != nil || !m.damageStopPhasesMatch(dir, final) {
		return ErrRecoveryRequired
	}
	pin, err := writeDamagePin(dir, "stop-completed.json", v)
	if err != nil {
		return err
	}
	h.pins["completed"] = pin
	status, err := m.terminalDamageStop(dir, r)
	if err != nil {
		return err
	}
	if err = check(commit); err != nil {
		return err
	}
	if sameJournalEntry(root, damageAllocationJournal, dir) != nil {
		return ErrRecoveryRequired
	}
	h.complete = true
	s.status = status
	return nil
}

// StopCheckpointDamageRuntime requires the manager's independently
// confirmed result. A request cannot create or adopt a process. Select
// the key and node from helper trust on every grant check.
func (f *PersistentFleet) StopCheckpointDamageRuntime(ctx context.Context, r CheckpointDamageRecoveryResult, id string, g executiongrant.Grant, trust func() (string, string)) (PersistentStatus, error) {
	if trust == nil {
		return PersistentStatus{}, ErrInvalid
	}
	return f.stopDamageRuntime(ctx, r, id, g, func() damageGrantTrust {
		public, node := trust()
		return damageGrantTrust{public, node, r.Command.Candidate.Identity.NodeGenerationSHA256}
	})
}
