package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

// recoverInterruptedStart retires a create whose helper died after its start
// intent and before its started record (LNX-01). It runs only under the
// explicit operator recovery request and under the same rules as the
// started-owner path: exact identity, a dead preparing helper, pinned
// resources, a durable recovery intent before any mutation, and retained
// disks. It never signals or adopts a process.
//
// The terminal it publishes is the never-started stopped record that
// failedCleanStart publishes for an in-process failure, so the control plane
// releases only compute and the retained disks stay charged until an
// ordinary deletion.
//
// The ownership shapes it accepts are those a crash can leave in creation
// order (persistent_linux.go): no prepared record (no process was spawned;
// resource absence is proved, nothing is removed), a prepared record without
// a launched record (the pinned cgroup must be empty or gone), and both
// records. A zero-length record is the poisoned form writeExclusive and
// ownershipWrite leave on a failed write or data fsync: it never committed
// and is treated as absent. A start that died between creating its network
// namespace or cgroup and its prepared record has objects without a pinned
// identity (LNX-18). Without an N3 attribution they are never removed here,
// and recovery is refused (docs/lnx-01-interrupted-create.md). With one
// (interrupted_create_n3.go: the create's kernel intent, or a reviewed
// operator evidence record), proofs.unpinned validates and removes them by
// their derived names, and the recovery intent and receipt bind the
// attribution.
func (m *PersistentManager) recoverInterruptedStart(ctx context.Context, r RecoveryRequest, intent PersistentStatus, proofs interruptedStartProofs) (RecoveryReceipt, error) {
	var zero RecoveryReceipt
	if proofs.absent == nil || proofs.validate == nil || proofs.cleanup == nil {
		return zero, ErrRecoveryRequired
	}
	if intent.Version != 1 || intent.Scope != "persistent_linux_runtime" || intent.OperationID != r.OperationID || intent.CommandSHA256 != r.CommandSHA256 || intent.ProfileSHA256 != profileHash(m.p) || intent.State != "starting" || intent.StoppedAt != nil || intent.Shutdown != nil || intent.StartedAt.IsZero() || !sameRuntimeProfile(intent.RuntimeProfile, m.p.RuntimeProfile) || intent.RuntimeProfileSHA256 != m.p.RuntimeProfileSHA256 || intent.NetworkMode != persistentNetworkMode(m.p) {
		return zero, ErrRecoveryRequired
	}
	prepared, launched, kernel, e := readInterruptedOwnership(m.p.Workspace, r.OperationID)
	if e != nil {
		return zero, e
	}
	hash := ""
	var attribution *unpinnedAttribution
	if prepared != nil {
		shape := m.p.RuntimeShape()
		if prepared.OperationID != r.OperationID || prepared.CommandSHA256 != r.CommandSHA256 || prepared.ProfileSHA256 != intent.ProfileSHA256 || prepared.RuntimeProfileSHA256 != shape.SHA256() || prepared.RuntimeUID != m.p.UID || prepared.RuntimeGID != m.p.GID || prepared.NetworkMode != intent.NetworkMode || prepared.PreparedAtUTC.Before(intent.StartedAt) {
			return zero, ErrRecoveryRequired
		}
		// N3 (a): the kernel intent of a prepared start must name the helper,
		// boot and work directory the prepared record pins.
		if kernel != nil && (kernel.Validate() != nil || kernel.OperationID != r.OperationID || kernel.Helper != prepared.Helper || kernel.BootID != prepared.BootID || kernel.Work != prepared.Work || prepared.PreparedAtUTC.Before(kernel.IntendedAtUTC)) {
			return zero, ErrRecoveryRequired
		}
		if hash, e = prepared.SHA256(); e != nil {
			return zero, e
		}
	} else if attribution, e = unpinnedAttributionFor(r, intent, kernel); e != nil {
		return zero, e
	}
	if attribution != nil && proofs.unpinned == nil {
		return zero, ErrRecoveryRequired
	}
	prove := func(drain bool) error {
		if prepared == nil {
			if attribution != nil {
				return proofs.unpinned(ctx, m.p, r.OperationID, *attribution, drain)
			}
			return proofs.absent(ctx, m.p, r.OperationID)
		}
		if drain {
			return proofs.cleanup(ctx, m.p, *prepared, launched)
		}
		return proofs.validate(ctx, m.p, *prepared, launched)
	}
	dir := filepath.Join(m.p.Workspace, "persistent")
	work, journal, e := recoveryDir(m.p.Workspace)
	if e != nil {
		return zero, e
	}
	defer work.Close()
	defer journal.Close()
	if e = discardUncommittedRecovery(journal, r.OperationID); e != nil {
		return zero, e
	}
	expected := persistentRecoveryIntent{Version: 1, Scope: "persistent_linux_recovery_intent", RecoveryRequest: r, ProfileSHA256: intent.ProfileSHA256, PreparedSHA256: hash}
	if attribution != nil {
		expected.Attribution, expected.AttributionSHA256 = attribution.Kind, attribution.SHA256
	}
	name := r.OperationID + ".intent.json"
	var existing persistentRecoveryIntent
	e = ownershipRead(journal, name, &existing)
	if e == nil {
		if existing != expected {
			return zero, ErrRecoveryRequired
		}
	} else if errors.Is(e, os.ErrNotExist) {
		// An in-process failed start already published its own terminal.
		if _, err := os.Lstat(filepath.Join(dir, r.OperationID+".stopped.json")); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
		if e = prove(false); e != nil {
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
		if !validInterruptedReceipt(receipt, expected, intent) {
			return zero, ErrRecoveryRequired
		}
		// As on the started path: repairing the publication gap proves the
		// resources gone again before the terminal is released.
		if _, err := os.Lstat(filepath.Join(dir, r.OperationID+".stopped.json")); os.IsNotExist(err) {
			if e = prove(true); e != nil {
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
		// Only this path publishes a terminal after the recovery intent, and
		// it writes the receipt first. A terminal without a receipt is D3
		// evidence the tenant network prune may have acted on, so the proofs
		// never run then (tenant_network_retention_guard_test.go).
		if _, err := os.Lstat(filepath.Join(dir, r.OperationID+".stopped.json")); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
		if e = prove(true); e != nil {
			return zero, e
		}
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		now := time.Now().UTC()
		if !now.After(intent.StartedAt) {
			return zero, ErrRecoveryRequired
		}
		receipt = RecoveryReceipt{Version: 1, Scope: "persistent_linux_recovery", RecoveryRequest: r, ProfileSHA256: intent.ProfileSHA256, PreparedSHA256: hash, RecoveredAtUTC: now, Cause: RecoveryCauseInterruptedCreate, CleanupVerified: true, DisksPreserved: true, Status: interruptedStopped(intent, now), Attribution: expected.Attribution, AttributionSHA256: expected.AttributionSHA256}
		if !receipt.Valid() {
			return zero, ErrRecoveryRequired
		}
		if e = ownershipWrite(journal, r.OperationID+".receipt.json", receipt); e != nil {
			return zero, e
		}
	} else {
		return zero, e
	}
	if e = publishRecoveredStopped(dir, r.OperationID, receipt.Status); e != nil {
		return zero, e
	}
	return receipt, nil
}

// interruptedStopped is the cleaned never-started terminal of an intent.
func interruptedStopped(intent PersistentStatus, at time.Time) PersistentStatus {
	stopped := intent
	stopped.State = "stopped"
	stopped.StoppedAt = &at
	stopped.Evidence.CleanupVerified = true
	return stopped
}

func validInterruptedReceipt(r RecoveryReceipt, i persistentRecoveryIntent, intent PersistentStatus) bool {
	if !r.Valid() || r.Cause != RecoveryCauseInterruptedCreate || r.RecoveryRequest != i.RecoveryRequest || r.ProfileSHA256 != i.ProfileSHA256 || r.PreparedSHA256 != i.PreparedSHA256 || r.Attribution != i.Attribution || r.AttributionSHA256 != i.AttributionSHA256 || !r.RecoveredAtUTC.After(intent.StartedAt) {
		return false
	}
	return reflect.DeepEqual(r.Status, interruptedStopped(intent, r.RecoveredAtUTC))
}

// readInterruptedOwnership reads the ownership records an interrupted create
// left: nil for a record never committed (absent or zero-length). A launched
// record without a prepared record, and any containment record (cold
// recovery, not create), are refused. The kernel intent (N3, LNX-18 (a)) is
// returned as read; its binding is checked by the caller.
func readInterruptedOwnership(workspace, id string) (*PersistentOwnership, *LaunchedOwnership, *CreateKernelIntent, error) {
	if _, e := os.Lstat(filepath.Join(workspace, "persistent-ownership")); os.IsNotExist(e) {
		return nil, nil, nil, nil
	} else if e != nil {
		return nil, nil, nil, e
	}
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return nil, nil, nil, e
	}
	defer work.Close()
	defer dir.Close()
	// Names an uncommitted record left (a poisoned write returns before its
	// directory barrier) become durable before a recovery reports success
	// over them. Reading a committed record syncs the directory too; this
	// covers a window where none is read (N3: a failed kernel-intent write).
	if e = durableSyncDirFile(dir, "read:persistent-ownership"); e != nil {
		return nil, nil, nil, e
	}
	if absent, e := ownershipRecordUncommitted(dir, id+".containment.json"); e != nil || !absent {
		return nil, nil, nil, ErrRecoveryRequired
	}
	var kernel *CreateKernelIntent
	kernelAbsent, e := ownershipRecordUncommitted(dir, id+createKernelIntentSuffix)
	if e != nil {
		return nil, nil, nil, e
	}
	if !kernelAbsent {
		var k CreateKernelIntent
		if e = ownershipRead(dir, id+createKernelIntentSuffix, &k); e != nil {
			return nil, nil, nil, e
		}
		if k.OperationID != id || k.Validate() != nil {
			return nil, nil, nil, ErrRecoveryRequired
		}
		kernel = &k
	}
	absent, e := ownershipRecordUncommitted(dir, id+".prepared.json")
	if e != nil {
		return nil, nil, nil, e
	}
	launchAbsent, e := ownershipRecordUncommitted(dir, id+".launched.json")
	if e != nil {
		return nil, nil, nil, e
	}
	if absent {
		if !launchAbsent {
			return nil, nil, nil, ErrRecoveryRequired
		}
		return nil, nil, kernel, nil
	}
	var prepared PersistentOwnership
	if e = ownershipRead(dir, id+".prepared.json", &prepared); e != nil {
		return nil, nil, nil, e
	}
	if prepared.OperationID != id || prepared.Validate() != nil {
		return nil, nil, nil, ErrRecoveryRequired
	}
	if launchAbsent {
		return &prepared, nil, kernel, nil
	}
	var launched LaunchedOwnership
	if e = ownershipRead(dir, id+".launched.json", &launched); e != nil {
		return nil, nil, nil, e
	}
	if launched.Validate(prepared) != nil {
		return nil, nil, nil, ErrRecoveryRequired
	}
	return &prepared, &launched, kernel, nil
}

// ownershipRecordUncommitted reports a record absent or in its zero-length
// poisoned form. Any other unsafe inode is refused.
func ownershipRecordUncommitted(dir *os.File, name string) (bool, error) {
	var st unix.Stat_t
	e := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if e == unix.ENOENT {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 {
		return false, ErrRecoveryRequired
	}
	return st.Size == 0, nil
}
