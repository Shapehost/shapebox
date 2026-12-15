package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// RecoveryRequest authorizes only retirement of an exactly identified dead owner.
// It never authorizes process adoption, signaling, or a replacement launch.
type RecoveryRequest struct {
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	RecoveryID    string `json:"recovery_id"`
}

func (r RecoveryRequest) Valid() bool {
	return operationPattern.MatchString(r.OperationID) && digestPattern.MatchString(r.CommandSHA256) && operationPattern.MatchString(r.RecoveryID)
}

type RecoveryReceipt struct {
	Version int    `json:"version"`
	Scope   string `json:"scope"`
	RecoveryRequest
	ProfileSHA256   string           `json:"profile_sha256"`
	PreparedSHA256  string           `json:"prepared_sha256"`
	RecoveredAtUTC  time.Time        `json:"recovered_at_utc"`
	Cause           string           `json:"cause"`
	CleanupVerified bool             `json:"cleanup_verified"`
	DisksPreserved  bool             `json:"disks_preserved"`
	Status          PersistentStatus `json:"status"`
	// Attribution and AttributionSHA256 name the N3 rule (LNX-18 option (a)
	// or (b)) under which an interrupted create's unpinned kernel objects
	// were removed, and the record it rests on. Absent on every other
	// receipt, so older receipts keep their exact bytes.
	Attribution       string `json:"attribution,omitempty"`
	AttributionSHA256 string `json:"attribution_sha256,omitempty"`
}

// RecoveryCauseInterruptedCreate is the cause of a receipt that retired a
// start whose helper died before its started record (LNX-01): the status is
// the cleaned never-started form failedCleanStart publishes in-process, and
// PreparedSHA256 is empty when the start died before its prepared ownership.
const RecoveryCauseInterruptedCreate = "create_interrupted"

func (r RecoveryReceipt) Valid() bool {
	base := r.Version == 1 && r.Scope == "persistent_linux_recovery" && r.RecoveryRequest.Valid() && digestPattern.MatchString(r.ProfileSHA256) && ownershipTime(r.RecoveredAtUTC) && r.CleanupVerified && r.DisksPreserved && r.Status.ValidObservation() && r.Status.State == "stopped" && r.Status.OperationID == r.OperationID && r.Status.CommandSHA256 == r.CommandSHA256 && r.Status.ProfileSHA256 == r.ProfileSHA256 && r.Status.StoppedAt != nil && r.Status.StoppedAt.Equal(r.RecoveredAtUTC)
	switch r.Cause {
	case "helper_owner_lost":
		return base && r.Attribution == "" && r.AttributionSHA256 == "" && digestPattern.MatchString(r.PreparedSHA256) && r.Status.StartedSuccessfully()
	case RecoveryCauseInterruptedCreate:
		return base && validInterruptedAttribution(r.PreparedSHA256, r.Attribution, r.AttributionSHA256) && (r.PreparedSHA256 == "" || digestPattern.MatchString(r.PreparedSHA256)) && !r.Status.StartedSuccessfully()
	}
	return false
}

// validInterruptedAttribution: an N3 attribution exists only for a create
// that died before its prepared record (LNX-18), and names its record.
func validInterruptedAttribution(prepared, kind, digest string) bool {
	if kind == "" {
		return digest == ""
	}
	return prepared == "" && (kind == AttributionKernelIntent || kind == AttributionOperatorEvidence) && digestPattern.MatchString(digest)
}

type persistentRecoveryIntent struct {
	Version int    `json:"version"`
	Scope   string `json:"scope"`
	RecoveryRequest
	ProfileSHA256  string `json:"profile_sha256"`
	PreparedSHA256 string `json:"prepared_sha256"`
	// As in RecoveryReceipt: the N3 attribution an LNX-18 recovery binds.
	Attribution       string `json:"attribution,omitempty"`
	AttributionSHA256 string `json:"attribution_sha256,omitempty"`
}
type persistentRecoveryProof func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error

// interruptedStartProofs are the resource proofs of an interrupted create
// (LNX-01). absent proves that a start which died before its prepared
// ownership left no isolation object behind: no process can exist then (the
// jailer is spawned only after the prepared record), and objects without a
// pinned identity are never removed. validate and cleanup are the dead-owner
// proofs of recoverStopped for a prepared start, with launched nil when the
// start died before its launched record: the pinned cgroup must then be empty
// or gone, which proves that no spawned process survives.
//
// unpinned is the N3 proof of the LNX-18 window (a create that died between
// its network namespace and its prepared record): under an attribution
// (interrupted_create_n3.go) it validates every object of the window by its
// derived name (drain false) or removes them and releases the network claim
// (drain true). nil refuses every attributed recovery.
type interruptedStartProofs struct {
	absent            func(context.Context, Profile, string) error
	validate, cleanup func(context.Context, Profile, PersistentOwnership, *LaunchedOwnership) error
	unpinned          func(context.Context, Profile, string, unpinnedAttribution, bool) error
}

func (m *PersistentManager) RecoverStopped(ctx context.Context, r RecoveryRequest) (RecoveryReceipt, error) {
	return m.recoverStoppedWith(ctx, r, validatePersistentRecoveryResources, recoverPersistentResources, &interruptedStartProofs{absent: interruptedStartAbsent, validate: validateInterruptedStartResources, cleanup: recoverInterruptedStartResources, unpinned: interruptedUnpinnedResources})
}

// recoverStopped retires only a start that published its started record; an
// interrupted create is refused (callers that test the started path).
func (m *PersistentManager) recoverStopped(ctx context.Context, r RecoveryRequest, validate, cleanup persistentRecoveryProof) (RecoveryReceipt, error) {
	return m.recoverStoppedWith(ctx, r, validate, cleanup, nil)
}
func (m *PersistentManager) recoverStoppedWith(ctx context.Context, r RecoveryRequest, validate, cleanup persistentRecoveryProof, interrupted *interruptedStartProofs) (RecoveryReceipt, error) {
	var zero RecoveryReceipt
	if !r.Valid() {
		return zero, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkpointRetirementFence(m.p.Workspace); err != nil {
		return RecoveryReceipt{}, err
	}
	if e := ctx.Err(); e != nil {
		return zero, e
	}
	if m.closed || (m.ctx != nil && m.ctx.Err() != nil) || m.session != nil || m.lock != nil || m.guestExecPending() {
		return zero, ErrRecoveryRequired
	}
	lock, e := persistentProfileLock(m.p)
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	// A new helper has lost the in-memory authorized shutdown fence. Check
	// before repairing even an empty intent or unpublished recovery record.
	if e = requireNoShutdownForRecovery(lock, r.OperationID); e != nil {
		return zero, e
	}
	// N3, LNX-19: a zero-length start intent fences history for every owner
	// on the host; the rule discards it before history is read.
	if interrupted != nil {
		if handled, e := m.discardEmptyStartIntent(ctx, r, interrupted.absent); handled {
			return zero, e
		}
	}
	if e = discardUnpublishedRecoveredStop(m.p.Workspace, r); e != nil {
		return zero, e
	}
	history, e := m.historyForRecovery(r.OperationID)
	if e != nil {
		return zero, e
	}
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		return zero, e
	}
	for id, phase := range lineage.Records {
		if !phase.Launch {
			return zero, ErrRecoveryRequired
		}
		if _, done := history[id]; !done && id != r.OperationID {
			return zero, ErrRecoveryRequired
		}
	}
	if e = restartNotDeleted(m.p.Workspace, r.OperationID); e != nil {
		return zero, e
	}
	dir := filepath.Join(m.p.Workspace, "persistent")
	var intent, started PersistentStatus
	for _, item := range []struct {
		suffix string
		target *PersistentStatus
	}{{".intent.json", &intent}, {".started.json", &started}} {
		raw, err := readJournalMode(filepath.Join(dir, r.OperationID+item.suffix), true)
		// LNX-01: a start whose helper died before its started record. The
		// intent was read first; restarts keep their own lineage contract.
		if item.suffix == ".started.json" && errors.Is(err, os.ErrNotExist) && interrupted != nil {
			if _, linked := lineage.Records[r.OperationID]; linked {
				return zero, ErrRecoveryRequired
			}
			return m.recoverInterruptedStart(ctx, r, intent, *interrupted)
		}
		if err != nil || decode(raw, item.target) != nil {
			return zero, ErrRecoveryRequired
		}
	}
	if started.OperationID != r.OperationID || started.CommandSHA256 != r.CommandSHA256 || started.ProfileSHA256 != profileHash(m.p) || started.State != "running" || !started.ValidObservation() || intent.OperationID != started.OperationID || intent.CommandSHA256 != started.CommandSHA256 || intent.ProfileSHA256 != started.ProfileSHA256 || !intent.StartedAt.Equal(started.StartedAt) || !sameRuntimeProfile(started.RuntimeProfile, m.p.RuntimeProfile) || started.RuntimeProfileSHA256 != m.p.RuntimeProfileSHA256 {
		return zero, ErrRecoveryRequired
	}
	prepared, e := readPersistentPrepared(m.p.Workspace, r.OperationID)
	if e != nil {
		return zero, e
	}
	launched, e := readPersistentLaunched(m.p.Workspace, r.OperationID)
	if e != nil || launched.Validate(prepared) != nil {
		return zero, ErrRecoveryRequired
	}
	shape := m.p.RuntimeShape()
	if prepared.OperationID != r.OperationID || prepared.CommandSHA256 != r.CommandSHA256 || prepared.ProfileSHA256 != started.ProfileSHA256 || prepared.RuntimeProfileSHA256 != shape.SHA256() || prepared.RuntimeUID != m.p.UID || prepared.RuntimeGID != m.p.GID || started.Evidence.RuntimeUID != m.p.UID || prepared.NetworkMode != started.NetworkMode || prepared.PreparedAtUTC.Before(started.StartedAt) {
		return zero, ErrRecoveryRequired
	}
	hash, e := prepared.SHA256()
	if e != nil {
		return zero, e
	}
	work, journal, e := recoveryDir(m.p.Workspace)
	if e != nil {
		return zero, e
	}
	defer work.Close()
	defer journal.Close()
	if e = discardUncommittedRecovery(journal, r.OperationID); e != nil {
		return zero, e
	}
	expected := persistentRecoveryIntent{Version: 1, Scope: "persistent_linux_recovery_intent", RecoveryRequest: r, ProfileSHA256: started.ProfileSHA256, PreparedSHA256: hash}
	name := r.OperationID + ".intent.json"
	var existing persistentRecoveryIntent
	e = ownershipRead(journal, name, &existing)
	if e == nil {
		if existing != expected {
			return zero, ErrRecoveryRequired
		}
	} else if errors.Is(e, os.ErrNotExist) {
		// A normal stop cannot be relabeled as owner-loss recovery.
		if _, err := os.Lstat(filepath.Join(dir, r.OperationID+".stopped.json")); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
		if e = validate(ctx, m.p, prepared, launched); e != nil {
			return zero, e
		}
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		if e = ownershipWrite(journal, name, expected); e != nil {
			return zero, e
		}
	} else {
		return zero, e
	}
	var receipt RecoveryReceipt
	e = ownershipRead(journal, r.OperationID+".receipt.json", &receipt)
	if e == nil {
		if !validRecoveryReceipt(receipt, expected, started) {
			return zero, ErrRecoveryRequired
		}
		// Repairing an interrupted publication is a new terminal authority decision:
		// prove resources absent and retained disks exact again before releasing it.
		if _, err := os.Lstat(filepath.Join(dir, r.OperationID+".stopped.json")); os.IsNotExist(err) {
			if e = cleanup(ctx, m.p, prepared, launched); e != nil {
				return zero, e
			}
			if e = ctx.Err(); e != nil {
				return zero, e
			}
		} else if err != nil {
			return zero, err
		}
	} else if errors.Is(e, os.ErrNotExist) {
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		if e = cleanup(ctx, m.p, prepared, launched); e != nil {
			return zero, e
		}
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		now := time.Now().UTC()
		if !now.After(started.StartedAt) {
			return zero, ErrRecoveryRequired
		}
		stopped := started
		stopped.State = "stopped"
		stopped.StoppedAt = &now
		stopped.Evidence.CleanupVerified = true
		receipt = RecoveryReceipt{Version: 1, Scope: "persistent_linux_recovery", RecoveryRequest: r, ProfileSHA256: started.ProfileSHA256, PreparedSHA256: hash, RecoveredAtUTC: now, Cause: "helper_owner_lost", CleanupVerified: true, DisksPreserved: true, Status: stopped}
		if e = ownershipWrite(journal, r.OperationID+".receipt.json", receipt); e != nil {
			return zero, e
		}
	} else {
		return zero, e
	}
	// Receipt publication precedes the ordinary stopped proof. A retry repairs
	// only this final publication gap; it never repeats a guest operation.
	if e = publishRecoveredStopped(dir, r.OperationID, receipt.Status); e != nil {
		return zero, e
	}
	return receipt, nil
}
func validRecoveryReceipt(r RecoveryReceipt, i persistentRecoveryIntent, started PersistentStatus) bool {
	if !r.Valid() || r.Version != 1 || r.Scope != "persistent_linux_recovery" || r.RecoveryRequest != i.RecoveryRequest || r.ProfileSHA256 != i.ProfileSHA256 || r.PreparedSHA256 != i.PreparedSHA256 || r.Cause != "helper_owner_lost" || !r.CleanupVerified || !r.DisksPreserved || !ownershipTime(r.RecoveredAtUTC) || !r.RecoveredAtUTC.After(started.StartedAt) {
		return false
	}
	expected := started
	expected.State = "stopped"
	expected.StoppedAt = &r.RecoveredAtUTC
	expected.Evidence.CleanupVerified = true
	return r.Status.ValidObservation() && reflect.DeepEqual(r.Status, expected)
}
func publishRecoveredStopped(dir, id string, status PersistentStatus) error {
	path := filepath.Join(dir, id+".stopped.json")
	raw, e := readJournalMode(path, true)
	if e == nil {
		var old PersistentStatus
		if decode(raw, &old) != nil || !reflect.DeepEqual(old, status) {
			return ErrRecoveryRequired
		}
		return syncDir(dir)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return writeExclusive(dir, id+".stopped.json", status)
}

// recoveryUncommitted reports a zero-length record in its only safe form.
// Any other unsafe inode is refused; a missing one is not zero-length.
func recoveryUncommitted(dir *os.File, name string) (bool, error) {
	var st unix.Stat_t
	e := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if e == unix.ENOENT {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if st.Size != 0 {
		return false, nil
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 {
		return false, ErrRecoveryRequired
	}
	return true, nil
}

// discardUncommittedRecovery unlinks the operation's zero-length recovery
// intent or receipt before a replay reads them. Neither committed: the
// intent precedes every mutation of its recovery, and the receipt precedes
// the stopped publication, so a replay that writes them again repeats only
// idempotent proofs and drains. Found by the N3 crash-at-each-step tests:
// before this, a kill inside either write fenced the owner for good. Called
// with the manager mutex and the owner lock held.
func discardUncommittedRecovery(journal *os.File, id string) error {
	for _, name := range []string{id + ".intent.json", id + ".receipt.json"} {
		zero, e := recoveryUncommitted(journal, name)
		if e != nil {
			return e
		}
		if !zero {
			continue
		}
		if e = durableNamespace("unlink", "recovery-uncommitted:"+name, func() error { return unix.Unlinkat(int(journal.Fd()), name, 0) }); e != nil {
			return e
		}
		if e = durableSyncDirFile(journal, "recovery-uncommitted:"+name); e != nil {
			return e
		}
	}
	return nil
}

// discardUnpublishedRecoveredStop: a kill inside publishRecoveredStopped's
// write leaves persistent/<id>.stopped.json zero-length, which fences history.
// When this request's receipt is committed, that record's exact bytes are the
// receipt's status, so nothing was lost: the zero-length record is unlinked
// under the owner lock and the replay below proves the resources gone again
// and publishes it (the receipt-gap path). Without a committed receipt of this
// request (for example failedCleanStart's own terminal) it stays refused.
// Found by the N3 crash-at-each-step tests; it applies to every recovery.
func discardUnpublishedRecoveredStop(workspace string, r RecoveryRequest) error {
	// The record is inspected and unlinked through one descriptor of the
	// lifecycle directory (SEC-86), and its inode is re-checked before the
	// unlink.
	fd, e := unix.Open(filepath.Join(workspace, "persistent"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	name := r.OperationID + ".stopped.json"
	var st unix.Stat_t
	e = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if e == unix.ENOENT {
		return nil
	}
	if e != nil {
		return e
	}
	if st.Size != 0 {
		return nil
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return ErrRecoveryRequired
	}
	if _, e = os.Lstat(filepath.Join(workspace, "persistent-recovery")); e != nil {
		return ErrRecoveryRequired
	}
	work, journal, e := recoveryDir(workspace)
	if e != nil {
		return e
	}
	defer work.Close()
	defer journal.Close()
	var receipt RecoveryReceipt
	if e = ownershipRead(journal, r.OperationID+".receipt.json", &receipt); e != nil || !receipt.Valid() || receipt.RecoveryRequest != r {
		return ErrRecoveryRequired
	}
	var again unix.Stat_t
	if e = unix.Fstatat(fd, name, &again, unix.AT_SYMLINK_NOFOLLOW); e != nil || again.Dev != st.Dev || again.Ino != st.Ino || again.Size != 0 || again.Nlink != 1 {
		return ErrRecoveryRequired
	}
	if e = durableNamespace("unlink", "recovery-unpublished:"+name, func() error { return unix.Unlinkat(fd, name, 0) }); e != nil {
		return e
	}
	return durableSyncDir(fd, "recovery-unpublished:persistent")
}

// Separate namespace keeps existing lifecycle/history grammars unchanged.
func recoveryDir(workspace string) (*os.File, *os.File, error) {
	fd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, nil, e
	}
	work := os.NewFile(uintptr(fd), workspace)
	fail := func(err error) (*os.File, *os.File, error) { work.Close(); return nil, nil, err }
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0700 {
		return fail(ErrRecoveryRequired)
	}
	if e = unix.Mkdirat(fd, "persistent-recovery", 0700); e != nil && e != unix.EEXIST {
		return fail(e)
	}
	if e = work.Sync(); e != nil {
		return fail(e)
	}
	child, e := unix.Openat(fd, "persistent-recovery", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return fail(e)
	}
	dir := os.NewFile(uintptr(child), "persistent-recovery")
	bad := func(err error) (*os.File, *os.File, error) { dir.Close(); return fail(err) }
	if unix.Fstat(child, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0700 {
		return bad(ErrRecoveryRequired)
	}
	entries, e := dir.ReadDir(2049)
	if (e != nil && e != io.EOF) || len(entries) > 2048 {
		return bad(ErrRecoveryRequired)
	}
	for _, entry := range entries {
		n := entry.Name()
		id := ""
		for _, suffix := range []string{".intent.json", ".receipt.json"} {
			if strings.HasSuffix(n, suffix) {
				id = strings.TrimSuffix(n, suffix)
				break
			}
		}
		if !operationPattern.MatchString(id) {
			return bad(ErrRecoveryRequired)
		}
		// Validate every sibling's safe inode and canonical JSON, even on replay.
		// A zero-length record never committed (ownershipWrite's poisoned
		// form, or a kill inside it): recoveryUncommitted discards it on its
		// own operation's replay.
		if zero, e := recoveryUncommitted(dir, n); e != nil {
			return bad(e)
		} else if zero {
			continue
		}
		var raw json.RawMessage
		if e = ownershipRead(dir, n, &raw); e != nil {
			return bad(e)
		}
	}
	return work, dir, nil
}
