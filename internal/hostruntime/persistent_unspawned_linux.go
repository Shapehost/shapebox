//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// CKP-108: a transition launch can refuse after prepareOwnership and before
// its child exists: the before-spawn guard (verify(true)) refused, the call
// was canceled, or command.Start failed. The boot then kept the prepared
// record, runtime cgroup, network namespace, staged network allocation and
// network journal "for the separately authorized terminal lifecycle", and no
// terminal accepted that state (M5 W5‴ I.5,
// docs/reports/m5-w5ppp-i5-diagnosis-2026-11-30.md, D2).
//
// A guarded (transition) boot now writes <id>.unspawned.json, fsynced, before
// its prepared record, and unlinks it, with a directory fsync, as the very
// last step before command.Start. While the record exists no child of the
// launch was ever spawned. That proof needs no live helper and no surviving
// cgroup, and an older helper never writes the record, so an older prepared
// launch keeps its ambiguous classification.
//
// With the record present the launch is settled by draining its preparation:
//
//  1. drain the pinned runtime resources still present (host link and table,
//     namespace, empty cgroup) and release the network allocation, with the
//     identity-pinned interrupted-start drain (drainRecoveryResources), which
//     never removes an unpinned object and finds finished steps in place;
//  2. remove the launch's checkpoint network request, which no
//     acknowledgement can follow, and the journal directory when it is empty;
//  3. remove the prepared record;
//  4. remove the unspawned record.
//
// After step 4 the workspace is a launch that stopped before its network
// journal and prepared record, which never_launched, repair and no-delivery
// already accept. The boot runs the four steps itself when its guard refuses.
// Any crash or failure leaves the unspawned record: never_launched
// preparation then accepts the remaining preparation read-only, and its
// execution completes the steps before its own fence.
const unspawnedSuffix = ".unspawned.json"

// persistentUnspawned is the unspawned record. It binds the launch command and
// the helper process that prepares it.
type persistentUnspawned struct {
	Version       int             `json:"version"`
	Scope         string          `json:"scope"`
	OperationID   string          `json:"operation_id"`
	CommandSHA256 string          `json:"command_sha256"`
	BootID        string          `json:"boot_id"`
	Helper        ProcessIdentity `json:"helper"`
	RecordedAt    time.Time       `json:"recorded_at"`
}

func (r persistentUnspawned) valid() bool {
	return r.Version == 1 && r.Scope == "persistent_linux_unspawned" && operationPattern.MatchString(r.OperationID) && digestPattern.MatchString(r.CommandSHA256) && bootIDPattern.MatchString(r.BootID) && r.Helper.PID > 0 && r.Helper.StartTicks > 0 && !r.RecordedAt.IsZero()
}

// validFor binds the record to the prepared ownership written after it.
func (r persistentUnspawned) validFor(p PersistentOwnership) bool {
	return r.valid() && p.Validate() == nil && p.OperationID == r.OperationID && p.CommandSHA256 == r.CommandSHA256 && p.BootID == r.BootID && p.Helper == r.Helper && !p.PreparedAtUTC.Before(r.RecordedAt)
}

// spawnRefusalHook is test-only: it is called at each settlement step with
// the step name, and a non-nil result stops the settlement there. Production
// never sets it.
var spawnRefusalHook func(step string) error

func spawnRefusalStep(step string) error {
	if spawnRefusalHook == nil {
		return nil
	}
	return spawnRefusalHook(step)
}

type spawnRefusalSelfKey struct{}

// recoveryHelperGone is recoveryDead, except that an unspawned launch may be
// drained by the live helper that prepared it: its unspawned record proves
// that this helper never spawned for it, and it holds the workspace lock. Any
// other live process with the prepared identity refuses.
func recoveryHelperGone(ctx context.Context, identity ProcessIdentity) error {
	if self, ok := ctx.Value(spawnRefusalSelfKey{}).(ProcessIdentity); ok && self == identity {
		if current, e := ownershipProcess(os.Getpid()); e == nil && current == identity {
			return nil
		}
	}
	return recoveryDead(identity)
}

func unspawnedBootID() (string, error) {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return "", e
	}
	return strings.TrimSpace(string(boot)), nil
}

// recordUnspawned writes the unspawned record before the prepared record.
func (s *persistentSession) recordUnspawned(commandSHA string) error {
	helper, e := ownershipProcess(os.Getpid())
	if e != nil {
		return e
	}
	boot, e := unspawnedBootID()
	if e != nil {
		return e
	}
	r := persistentUnspawned{Version: 1, Scope: "persistent_linux_unspawned", OperationID: s.id, CommandSHA256: commandSHA, BootID: boot, Helper: helper, RecordedAt: time.Now().UTC()}
	if !r.valid() {
		return ErrRecoveryRequired
	}
	work, dir, e := ownershipDir(s.p.Workspace, true)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	if e = ownershipRecordAbsent(dir, s.id+".prepared.json"); e != nil {
		return e
	}
	s.unspawned = true
	s.unspawnedRecord = &r
	return ownershipWrite(dir, s.id+unspawnedSuffix, r)
}

// restoreUnspawnedAfterFailedStart re-records the unspawned record when the
// spawn commit or command.Start failed. exec.Cmd.Start leaves Process nil only
// when no child exists: a child whose exec failed is reaped before Start
// returns. The same bytes are written again, so a commit that never unlinked
// the record is accepted as it is (ownershipWrite's EEXIST replay). The
// settlement still proves the cgroup empty and the namespace unused.
func (s *persistentSession) restoreUnspawnedAfterFailedStart() error {
	if s.unspawned || s.unspawnedRecord == nil || s.command == nil || s.command.Process != nil || s.done != nil {
		return ErrRecoveryRequired
	}
	work, dir, e := ownershipDir(s.p.Workspace, false)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	if e = ownershipWrite(dir, s.id+unspawnedSuffix, *s.unspawnedRecord); e != nil {
		return e
	}
	s.unspawned = true
	return nil
}

// releaseUnspawned is the spawn commit: the last step before command.Start.
// Once it begins, the launch is no longer provably unspawned.
func (s *persistentSession) releaseUnspawned() error {
	if !s.unspawned {
		return nil
	}
	s.unspawned = false
	return removeUnspawnedRecord(s.p.Workspace, s.id, "unspawned:spawn")
}

func removeUnspawnedRecord(workspace, id, label string) error {
	return removeOwnershipRecord(workspace, id+unspawnedSuffix, label)
}

func removeOwnershipRecord(workspace, name, label string) error {
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	if e = durableNamespace("unlink", label, func() error { return unix.Unlinkat(int(dir.Fd()), name, 0) }); e != nil && e != unix.ENOENT {
		return e
	}
	return durableSyncDirFile(dir, label)
}

// ownershipRecordAbsent requires a name to be absent, not merely uncommitted.
func ownershipRecordAbsent(dir *os.File, name string) error {
	var st unix.Stat_t
	if e := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		return ErrRecoveryRequired
	}
	return nil
}

// unspawnedLaunch is the durable state of an unspawned launch: its record and
// the prepared ownership, when one was committed.
type unspawnedLaunch struct {
	Record   persistentUnspawned
	Prepared *PersistentOwnership
}

// readUnspawned returns the unspawned launch of id, or nil when there is no
// unspawned record. A launch or containment record never coexists with it,
// and a prepared record must be the one written after it.
func readUnspawned(workspace, id string) (*unspawnedLaunch, error) {
	if !operationPattern.MatchString(id) {
		return nil, ErrInvalid
	}
	if _, e := os.Lstat(filepath.Join(workspace, "persistent-ownership", id+unspawnedSuffix)); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return nil, e
	}
	defer work.Close()
	defer dir.Close()
	out := &unspawnedLaunch{}
	if e = ownershipRead(dir, id+unspawnedSuffix, &out.Record); e != nil {
		return nil, e
	}
	if !out.Record.valid() || out.Record.OperationID != id {
		return nil, ErrRecoveryRequired
	}
	for _, name := range []string{id + ".launched.json", id + ".containment.json"} {
		if e = ownershipRecordAbsent(dir, name); e != nil {
			return nil, e
		}
	}
	if ownershipRecordAbsent(dir, id+".prepared.json") != nil {
		var prepared PersistentOwnership
		if e = ownershipRead(dir, id+".prepared.json", &prepared); e != nil {
			return nil, e
		}
		if !out.Record.validFor(prepared) {
			return nil, ErrRecoveryRequired
		}
		out.Prepared = &prepared
	}
	boot, e := unspawnedBootID()
	if e != nil || boot != out.Record.BootID {
		return nil, ErrRecoveryRequired
	}
	return out, nil
}

func (u *unspawnedLaunch) sha256() string {
	return snapshotHash(*u)
}

// inspectUnspawned proves, read-only, that every resource the unspawned launch
// still holds is exactly its own pinned object and that the settlement will
// accept it. It returns the launch's hash, or "" when there is none.
func inspectUnspawned(ctx context.Context, p Profile, id string) (string, error) {
	u, e := readUnspawned(p.Workspace, id)
	if e != nil || u == nil {
		return "", e
	}
	if e = unspawnedNetworkJournal(p.Workspace, id, false); e != nil {
		return "", e
	}
	if u.Prepared == nil {
		if e = unspawnedResourcesAbsent(ctx, p, id); e != nil {
			return "", e
		}
		return u.sha256(), nil
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	resources, e := inspectRecoveryResourcesMode(context.WithValue(ctx, spawnRefusalSelfKey{}, u.Prepared.Helper), p, *u.Prepared, nil, false)
	if resources != nil {
		resources.close()
	}
	if e != nil {
		return "", e
	}
	return u.sha256(), nil
}

// unspawnedResourcesAbsent is the proof for a record without a prepared
// ownership: nothing was pinned, so nothing may remain.
func unspawnedResourcesAbsent(ctx context.Context, p Profile, id string) error {
	if e := persistentDeleteResourcesAbsent(id); e != nil {
		return e
	}
	if p.networkWorkspace == "" {
		if persistentNetworkMode(p) != "isolated_no_nic" {
			return ErrRecoveryRequired
		}
		return nil
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	entries, e := readPool(p.networkWorkspace)
	if e != nil {
		return e
	}
	if entry, ok := entries[id]; ok && !entry.Released {
		return ErrRecoveryRequired
	}
	network, e := NewPersistentNetwork(p.networkWorkspace, id, "ac-persistent-"+id)
	if e != nil {
		return e
	}
	return network.VerifyGone(ctx)
}

// unspawnedNetworkJournal checks (and with remove, removes) the launch's
// checkpoint network journal. An unspawned launch can only have written its
// request: an acknowledgement or activation needs a running guest.
func unspawnedNetworkJournal(workspace, id string, remove bool) error {
	dir := filepath.Join(workspace, "checkpoint-network")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if e := trusted(dir, true); e != nil {
		return e
	}
	for _, phase := range []string{".ack.json", ".active.json"} {
		if _, e := os.Lstat(filepath.Join(dir, id+phase)); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	if !remove {
		return nil
	}
	root, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(root)
	parent, e := deleteOpen(root, "checkpoint-network")
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	if e = durableNamespace("unlink", "unspawned:network-request", func() error { return unix.Unlinkat(parent, id+".request.json", 0) }); e != nil && e != unix.ENOENT {
		return e
	}
	if e = durableSyncDir(parent, "unspawned:network-request"); e != nil {
		return e
	}
	// An empty journal directory is itself an unfinished journal to the reboot
	// inventory; it is removed only when this launch left it empty.
	e = durableNamespace("rmdir", "unspawned:network-journal", func() error { return unix.Unlinkat(root, "checkpoint-network", unix.AT_REMOVEDIR) })
	if e != nil && e != unix.ENOTEMPTY && e != unix.EEXIST && e != unix.ENOENT {
		return e
	}
	return durableSyncDir(root, "unspawned:network-journal")
}

// settleUnspawned completes the settlement of the unspawned launch of id.
// expected, when set, is the hash a preparation already inspected. It
// reports whether an unspawned record was found.
func settleUnspawned(ctx context.Context, p Profile, id, expected string) (bool, error) {
	u, e := readUnspawned(p.Workspace, id)
	if e != nil || u == nil {
		return false, e
	}
	if expected != "" && u.sha256() != expected {
		return true, ErrRecoveryRequired
	}
	if e = spawnRefusalStep("drain"); e != nil {
		return true, e
	}
	if u.Prepared != nil {
		lock, e := poolLock(ctx)
		if e != nil {
			return true, e
		}
		resources, e := inspectRecoveryResourcesMode(context.WithValue(ctx, spawnRefusalSelfKey{}, u.Prepared.Helper), p, *u.Prepared, nil, false)
		if e == nil {
			e = drainRecoveryResources(ctx, p, *u.Prepared, resources)
		}
		if resources != nil {
			resources.close()
		}
		lock.Close()
		if e != nil {
			return true, e
		}
	} else if e = unspawnedResourcesAbsent(ctx, p, id); e != nil {
		return true, e
	}
	if e = spawnRefusalStep("network_journal"); e != nil {
		return true, e
	}
	if e = unspawnedNetworkJournal(p.Workspace, id, true); e != nil {
		return true, e
	}
	if u.Prepared != nil {
		if e = spawnRefusalStep("prepared"); e != nil {
			return true, e
		}
		if e = removeOwnershipRecord(p.Workspace, id+".prepared.json", "unspawned:prepared"); e != nil {
			return true, e
		}
	}
	if e = spawnRefusalStep("record"); e != nil {
		return true, e
	}
	return true, removeUnspawnedRecord(p.Workspace, id, "unspawned:record")
}

// settleUnspawnedBoot settles a guarded boot that refused before its child
// existed. The settlement has its own bound: the request may already be
// canceled, and the launch's own resources should not wait for a terminal.
func (s *persistentSession) settleUnspawnedBoot(ctx context.Context) error {
	if !s.unspawned || s.command == nil || s.command.Process != nil || s.done != nil {
		return ErrRecoveryRequired
	}
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	found, e := settleUnspawned(work, s.p, s.id, "")
	if e != nil {
		return e
	}
	if !found {
		return ErrRecoveryRequired
	}
	s.unspawned = false
	// The drained objects are gone; nothing below may stop them again.
	s.netCreated, s.cgOwned = false, false
	if s.jailfd >= 0 {
		unix.Close(s.jailfd)
		s.jailfd = -1
	}
	s.stopped = true
	return nil
}

// clearUnspawnedAfterStop removes the record of a boot that failed before its
// prepared record and was fully stopped in process.
func (s *persistentSession) clearUnspawnedAfterStop() error {
	if !s.unspawned {
		return nil
	}
	if e := unspawnedNetworkJournal(s.p.Workspace, s.id, true); e != nil {
		return e
	}
	s.unspawned = false
	return removeUnspawnedRecord(s.p.Workspace, s.id, "unspawned:stopped")
}
