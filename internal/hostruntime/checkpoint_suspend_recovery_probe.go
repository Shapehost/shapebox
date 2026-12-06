package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// SuspendRecoveryProbeWindow bounds a suspend recovery probe challenge and
// its grant (docs/design/checkpoint-post-pause-recovery.md §4.2, slice S2).
const SuspendRecoveryProbeWindow = 30 * time.Second

// suspendRecoveryResidueLimit bounds an observation's residue: two jail
// outputs and the four capture artifacts.
const suspendRecoveryResidueLimit = 6

// SuspendRecoveryProbe is the control plane's challenge to observe one
// suspend that failed after its durable intent (CKP-105 follow-up, slice S2).
// It authorizes observation only: no removal, resume, exit or release.
type SuspendRecoveryProbe struct {
	Version     int            `json:"version"`
	ChallengeID string         `json:"challenge_id"`
	Suspend     SuspendCommand `json:"suspend"`
	IssuedAt    time.Time      `json:"issued_at"`
	ExpiresAt   time.Time      `json:"expires_at"`
}

func (q SuspendRecoveryProbe) Valid() bool {
	return q.Version == 1 && operationPattern.MatchString(q.ChallengeID) && q.Suspend.Valid() &&
		checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Suspend.IssuedAt) &&
		q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= SuspendRecoveryProbeWindow
}

func (q SuspendRecoveryProbe) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}

func (q SuspendRecoveryProbe) SHA256() string {
	if !q.Valid() {
		return ""
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-suspend-recovery-probe/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// SuspendRecoveryObservation is the helper's read-only answer to a probe: the
// residue class of the suspend computed under the manager lock from durable
// records and the live session (§2), the residue it would remove by identity,
// the store trace, and the exact live runtime when there is one. It is an
// observation, never permission to act: an abort (S3/S4) re-classifies.
type SuspendRecoveryObservation struct {
	Version       int                         `json:"version"`
	Probe         SuspendRecoveryProbe        `json:"probe"`
	RequestSHA256 string                      `json:"request_sha256"`
	Class         SuspendResidueClass         `json:"class"`
	Runtime       *checkpoint.RuntimeIdentity `json:"runtime,omitempty"`
	VMState       string                      `json:"vm_state,omitempty"`
	Residue       []SuspendResidueObject      `json:"residue"`
	Store         checkpoint.PublicationTrace `json:"store"`
	ObservedAt    time.Time                   `json:"observed_at"`
}

// SuspendResidueAbortable reports whether class may ever be aborted back to
// running (R0, R1). Every other class is held (§3.4).
func SuspendResidueAbortable(c SuspendResidueClass) bool {
	return c == SuspendResidueRunningUnpublished || c == SuspendResiduePausedUnpublished
}

// SuspendResidueClasses lists every class in a fixed order.
func SuspendResidueClasses() []SuspendResidueClass {
	return []SuspendResidueClass{SuspendResidueRunningUnpublished, SuspendResiduePausedUnpublished, SuspendResiduePublicationTraced, SuspendResidueSourceExited, SuspendResidueOwnerLost, SuspendResidueUnclassifiable}
}

func knownSuspendResidueClass(c SuspendResidueClass) bool {
	for _, k := range SuspendResidueClasses() {
		if c == k {
			return true
		}
	}
	return false
}

// suspendResidueNames is the fixed set of residue names of checkpoint id.
func suspendResidueNames(id string) map[string]bool {
	return map[string]bool{
		"jail/checkpoint-" + id + "-memory.bin": true, "jail/checkpoint-" + id + "-state.bin": true,
		"capture/" + checkpoint.RootFileName: true, "capture/" + checkpoint.DataFileName: true,
		"capture/" + checkpoint.MemoryFileName: true, "capture/" + checkpoint.StateFileName: true,
	}
}

// ValidFor checks the observation's binding to q and that its fields agree
// with its class the way classifySuspendResidue assigns them.
func (o SuspendRecoveryObservation) ValidFor(q SuspendRecoveryProbe) bool {
	if !q.Valid() || o.Version != 1 || o.Probe.SHA256() != q.SHA256() || o.RequestSHA256 != q.SHA256() || !knownSuspendResidueClass(o.Class) || !checkpointTime(o.ObservedAt) || !q.ValidAt(o.ObservedAt) || o.Residue == nil || len(o.Residue) > suspendRecoveryResidueLimit {
		return false
	}
	names := suspendResidueNames(q.Suspend.CheckpointID)
	for i, r := range o.Residue {
		if !names[r.Name] || r.Inode == 0 || r.Bytes < 0 || (i > 0 && o.Residue[i-1].Name >= r.Name) {
			return false
		}
	}
	s := q.Suspend.Source
	if o.Runtime != nil {
		r := *o.Runtime
		if r.OperationID != s.StartOperationID || r.CommandSHA256 != s.StartCommandSHA256 || r.HostBootID == "" || len(r.HostBootID) > 128 || r.PID <= 0 || r.StartTicks == 0 {
			return false
		}
	}
	switch o.VMState {
	case "":
	case "Running", "Paused", "unexpected":
		if o.Runtime == nil {
			return false
		}
	default:
		return false
	}
	t := o.Store
	switch o.Class {
	case SuspendResidueRunningUnpublished:
		return o.Runtime != nil && o.VMState == "Running" && len(o.Residue) == 0 && !t.Any()
	case SuspendResiduePausedUnpublished:
		return o.Runtime != nil && o.VMState == "Paused" && !t.Any()
	case SuspendResiduePublicationTraced:
		return t.Any()
	case SuspendResidueSourceExited:
		return t.Verified && t.SourceExit && !t.Stage && o.Runtime == nil
	case SuspendResidueOwnerLost:
		return !t.Any() && o.Runtime == nil && o.VMState == ""
	case SuspendResidueUnclassifiable:
		return len(o.Residue) == 0
	}
	return false
}

// SHA256 is the observation's digest, which a later abort command embeds.
func (o SuspendRecoveryObservation) SHA256() string {
	if !o.ValidFor(o.Probe) {
		return ""
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-suspend-recovery-observation/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// ErrSuspendRecoveryUndecided is the probe's answer while the source owner's
// Inspect gets no answer (a snapshot create may still run). No observation
// is made and nothing changes; the node probes again later.
var ErrSuspendRecoveryUndecided = errors.New("suspend recovery probe undecided")

// suspendResidueLive is implemented by a backend that can report the live
// owner facts of a failed suspend (persistentSession on Linux). It returns
// the owner facts, the exact runtime identity when the owner is live, and the
// open jail root (or -1). It changes nothing.
type suspendResidueLive interface {
	observeSuspendResidueOwner(context.Context) (suspendResidueOwner, *checkpoint.RuntimeIdentity, int)
}

// ProbeSuspendRecovery observes one unsettled suspend for the control plane
// (slice S2). Under the fleet's checkpoint-activity gate and the manager lock
// it computes the residue class of q.Suspend and returns it. It never
// creates a manager, takes no journal action, sends no Firecracker command
// other than Inspect, and removes nothing.
func (f *PersistentFleet) ProbeSuspendRecovery(ctx context.Context, q SuspendRecoveryProbe) (SuspendRecoveryObservation, error) {
	var zero SuspendRecoveryObservation
	if !q.ValidAt(time.Now().UTC()) {
		return zero, ErrInvalid
	}
	s := q.Suspend.Source
	f.mu.Lock()
	entries, err := f.entries()
	if err != nil {
		f.mu.Unlock()
		return zero, err
	}
	entry, ok := entries[s.StartOperationID]
	if !ok || entry.CommandSHA256 != s.StartCommandSHA256 || entry.Owner != s.DiskOwnerOperationID {
		f.mu.Unlock()
		return zero, ErrProfileConflict
	}
	m := f.managers[entry.Owner]
	if m == nil {
		// Do not use manager(): it creates directories and starts sweepers.
		p := f.p
		p.RuntimeProfile = cloneRuntimeProfile(entry.RuntimeProfile)
		p.RuntimeProfileSHA256 = entry.RuntimeProfileSHA256
		p.Workspace = filepath.Join(f.dir, entry.Owner)
		p.UID = entry.RuntimeUID
		p.GID = entry.RuntimeGID
		p.PersistentNetworkMode = entry.NetworkMode
		p.networkWorkspace = f.p.Workspace
		m = &PersistentManager{ctx: f.ctx, p: p}
	}
	call, done, err := f.beginRecoveryObservationLocked(ctx, entry.Owner)
	f.mu.Unlock()
	if err != nil {
		return zero, err
	}
	defer done()
	return m.probeSuspendRecovery(call, q)
}

func (m *PersistentManager) probeSuspendRecovery(ctx context.Context, q SuspendRecoveryProbe) (SuspendRecoveryObservation, error) {
	var zero SuspendRecoveryObservation
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !q.ValidAt(time.Now().UTC()) || ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	if m.lock == nil {
		// Directory flock acquisition changes no filesystem object.
		lock, err := persistentProfileLock(m.p)
		if err != nil {
			return zero, err
		}
		m.lock = lock
		defer func() { m.lock.Close(); m.lock = nil }()
	}
	s := q.Suspend.Source
	var owner suspendResidueOwner
	var runtime *checkpoint.RuntimeIdentity
	jailfd := -1
	foreign := false
	if m.session != nil {
		live, ok := m.session.(suspendResidueLive)
		if !ok || m.active.State != "suspending" || m.active.OperationID != s.StartOperationID || m.active.CommandSHA256 != s.StartCommandSHA256 {
			// A session that is not this suspend's source: nothing here is
			// accounted for.
			foreign = true
		} else {
			// The live half first: an Inspect answered after a cut snapshot
			// create means the create has ended (S0(a)), so the durable half
			// read next sees its final outputs.
			owner, runtime, jailfd = live.observeSuspendResidueOwner(ctx)
		}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	facts, err := observeSuspendResidueDurable(ctx, m.p, q.Suspend, jailfd)
	if err != nil {
		return zero, err
	}
	facts.Owner = owner
	var class SuspendResidueClass
	var residue []SuspendResidueObject
	if facts.Foreign || foreign {
		// Something here cannot be accounted for: an unreadable journal, an
		// unknown record, another unsettled suspend, or a session that is not
		// this suspend's source. The control plane already holds this
		// suspend's typed failure, so the answer is the held class rather
		// than no answer; nothing is named as residue.
		class = SuspendResidueUnclassifiable
	} else {
		class, residue, err = classifySuspendResidue(facts)
		if errors.Is(err, errSuspendResidueUndecided) {
			return zero, ErrSuspendRecoveryUndecided
		}
		if err != nil {
			return zero, err
		}
	}
	if residue == nil {
		residue = []SuspendResidueObject{}
	}
	out := SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: class, Residue: residue, Store: facts.Store, ObservedAt: time.Now().UTC()}
	if class != SuspendResidueUnclassifiable && owner.Session && !owner.PIDFDReadable && owner.IdentityEqual && runtime != nil {
		r := *runtime
		out.Runtime = &r
		out.VMState = owner.VMState
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if !out.ValidFor(q) {
		return zero, ErrRecoveryRequired
	}
	return out, nil
}
