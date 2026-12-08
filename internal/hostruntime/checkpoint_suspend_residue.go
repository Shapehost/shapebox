package hostruntime

import (
	"errors"
	"regexp"
	"sort"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Residue classes of a suspend that failed after its durable intent
// (docs/design/checkpoint-post-pause-recovery.md §2, slice S0). They are
// computed from durable records and the live session, never from the
// in-memory error. Only R0 and R1 can ever be aborted back to running; every
// other class is held. Slice S0 defines and tests the classification only:
// nothing calls it yet, and it changes nothing.
type SuspendResidueClass string

const (
	SuspendResidueRunningUnpublished SuspendResidueClass = "running_unpublished" // R0
	SuspendResiduePausedUnpublished  SuspendResidueClass = "paused_unpublished"  // R1
	SuspendResiduePublicationTraced  SuspendResidueClass = "publication_traced"  // R2
	SuspendResidueSourceExited       SuspendResidueClass = "source_exited"       // R3
	SuspendResidueOwnerLost          SuspendResidueClass = "owner_lost"          // R4
	SuspendResidueUnclassifiable     SuspendResidueClass = "unclassifiable"
)

// SuspendResidueObject is one RAM or disk copy a failed suspend left behind,
// bound by identity. Name is "jail/<name>" for a jail snapshot output and
// "capture/<name>" for a file of checkpoint-captures/<checkpoint>/.
type SuspendResidueObject struct {
	Name   string `json:"name"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Bytes  int64  `json:"bytes"`
}

// errSuspendResidueUndecided is the answer while the owner's Inspect gets no
// answer (a snapshot create may still run: Firecracker serves one API request
// at a time), or while its pidfd probe fails (LNX-23). It is not a class: the
// caller changes nothing and asks again.
var errSuspendResidueUndecided = errors.New("suspend residue undecided: owner inspect unanswered")

// suspendResidueFile is one observed directory entry.
type suspendResidueFile struct {
	Name          string
	Mode          uint32 // st_mode, type bits included
	UID, GID      uint32
	Nlink         uint64
	Size          int64
	Device, Inode uint64
}

// suspendResidueOwner is the live source as the manager observes it.
type suspendResidueOwner struct {
	// Session: the manager holds a live session for the source operation.
	Session bool
	// PIDFDReadable: the VMM's pidfd polled readable, so the VMM exited.
	PIDFDReadable bool
	// Unknown: the pidfd probe failed, so whether the VMM exited is not
	// known. The classification is undecided (LNX-23).
	Unknown bool
	// IdentityEqual: CheckpointRuntimeIdentity equals the launched record.
	IdentityEqual bool
	// VMState is Firecracker's answered state ("Running", "Paused"), or ""
	// when Inspect got no answer.
	VMState string
}

// suspendResidueFacts is everything the classifier reads.
type suspendResidueFacts struct {
	CheckpointID string
	// Intent and Receipt: the suspend's intent and receipt records exist.
	Intent, Receipt bool
	// Foreign: the checkpoint journal holds something the classifier cannot
	// account for (an unreadable projection, an unknown record name, another
	// unsettled suspend, an intent that differs from the command).
	Foreign bool
	Store   checkpoint.PublicationTrace
	// Jail lists the jail-root entries named like snapshot outputs
	// (checkpoint-<32 hex>-memory.bin or -state.bin), of any checkpoint.
	Jail []suspendResidueFile
	// CaptureDir: checkpoint-captures/<id>/ exists; Capture lists its entries.
	CaptureDir bool
	Capture    []suspendResidueFile
	Owner      suspendResidueOwner
	// Bounds and owners the residue must respect.
	RuntimeUID, RuntimeGID, HelperUID uint32
	MemoryBytes, DiskBytes            int64
}

const suspendResidueStateLimit = 64 << 20

var jailOutputName = regexp.MustCompile(`^checkpoint-[0-9a-f]{32}-(memory|state)\.bin$`)

const sIFMT, sIFREG = 0o170000, 0o100000

// classifySuspendResidue computes the residue class of an unsettled suspend
// and the residue it may remove by identity. It reads only its argument.
//
//   - A receipt, or no intent, is not an unsettled suspend (ErrInvalid).
//   - A foreign journal record, a residue object outside the fixed names, or
//     one that is not a regular file with the expected owner, nlink == 1 and
//     a size within its bound is unclassifiable.
//   - A verified publication with a recorded source exit is R3, but only if
//     the owner is gone; any other store trace is R2.
//   - With no trace, an owner that is not the exact live source (no session,
//     a readable pidfd, a changed identity) is R4.
//   - The exact live owner is R0 when Running with no residue, R1 when
//     Paused; an unanswered Inspect is no class at all.
func classifySuspendResidue(f suspendResidueFacts) (SuspendResidueClass, []SuspendResidueObject, error) {
	if !f.Intent || f.Receipt || !operationPattern.MatchString(f.CheckpointID) {
		return "", nil, ErrInvalid
	}
	if f.Foreign {
		return SuspendResidueUnclassifiable, nil, nil
	}
	memName, stateName := "checkpoint-"+f.CheckpointID+"-memory.bin", "checkpoint-"+f.CheckpointID+"-state.bin"
	jailLimits := map[string]int64{memName: f.MemoryBytes, stateName: suspendResidueStateLimit}
	captureLimits := map[string]int64{checkpoint.RootFileName: f.DiskBytes, checkpoint.DataFileName: f.DiskBytes, checkpoint.MemoryFileName: f.MemoryBytes, checkpoint.StateFileName: suspendResidueStateLimit}
	var residue []SuspendResidueObject
	accept := func(prefix string, file suspendResidueFile, limits map[string]int64, uid, gid uint32, checkGID bool) bool {
		limit, known := limits[file.Name]
		if !known || file.Mode&sIFMT != sIFREG || file.UID != uid || (checkGID && file.GID != gid) || file.Nlink != 1 || file.Size < 0 || file.Size > limit || file.Inode == 0 {
			return false
		}
		residue = append(residue, SuspendResidueObject{Name: prefix + file.Name, Device: file.Device, Inode: file.Inode, Bytes: file.Size})
		return true
	}
	for _, file := range f.Jail {
		if !accept("jail/", file, jailLimits, f.RuntimeUID, f.RuntimeGID, true) {
			return SuspendResidueUnclassifiable, nil, nil
		}
	}
	if len(f.Capture) != 0 && !f.CaptureDir {
		return SuspendResidueUnclassifiable, nil, nil
	}
	for _, file := range f.Capture {
		if !accept("capture/", file, captureLimits, f.HelperUID, 0, false) {
			return SuspendResidueUnclassifiable, nil, nil
		}
	}
	sort.Slice(residue, func(i, j int) bool { return residue[i].Name < residue[j].Name })
	for i := 1; i < len(residue); i++ {
		if residue[i].Name == residue[i-1].Name {
			return SuspendResidueUnclassifiable, nil, nil
		}
	}
	if f.Owner.Session && f.Owner.Unknown {
		// Neither live nor gone is proved: nothing is classified (LNX-23).
		return "", nil, errSuspendResidueUndecided
	}
	gone := !f.Owner.Session || f.Owner.PIDFDReadable || !f.Owner.IdentityEqual
	if f.Store.Verified && f.Store.SourceExit && !f.Store.Stage {
		if !gone {
			// A recorded source exit with the source still alive.
			return SuspendResidueUnclassifiable, nil, nil
		}
		return SuspendResidueSourceExited, residue, nil
	}
	if f.Store.Any() {
		return SuspendResiduePublicationTraced, residue, nil
	}
	if gone {
		return SuspendResidueOwnerLost, residue, nil
	}
	switch f.Owner.VMState {
	case "":
		return "", nil, errSuspendResidueUndecided
	case "Running":
		// A running guest never had a snapshot taken: no output, and at most
		// an empty capture directory.
		if len(residue) != 0 {
			return SuspendResidueUnclassifiable, nil, nil
		}
		return SuspendResidueRunningUnpublished, residue, nil
	case "Paused":
		return SuspendResiduePausedUnpublished, residue, nil
	}
	return SuspendResidueUnclassifiable, nil, nil
}
