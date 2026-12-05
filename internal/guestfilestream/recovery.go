package guestfilestream

import (
	"errors"
	"time"
)

// Journal recovery (BRW-80). A journal entry the engine cannot read is
// classified as one of three things:
//
//   - provably incomplete: a record (or its ".pending" scratch) whose bytes are
//     a strict prefix of a JSON object, optionally followed only by NUL bytes,
//     the shape a failed or interrupted write leaves. It is quarantined
//     automatically, with RecoveryEvidence written first;
//   - complete but never effective: a ".pending" record that decodes for this
//     transfer, an unrecorded payload or an empty transfer directory. These
//     are moved aside only for an abandoned transfer (Release, or the sweep
//     after retention). A live transfer keeps them and reports a held
//     JournalError;
//   - anything else (a name outside the fixed set, an unsafe file, bytes that
//     are not a prefix of a record, a record of another command). The engine
//     changes nothing and fails closed with a JournalError that needs a
//     reviewed operator repair.
const (
	RecoveryTornPending      = "torn_pending"
	RecoveryTornRecord       = "torn_record"
	RecoveryAbandonedPending = "abandoned_pending"
	RecoveryOrphanPayload    = "orphan_payload"
	RecoveryEmptyTransfer    = "empty_transfer"
)

// QuarantineRetention is how long recovery evidence of a finished transfer
// stays in the quarantine. The sweep prunes it afterwards (see
// pruneQuarantine).
const QuarantineRetention = 7 * 24 * time.Hour

// JournalError kinds. Held kinds clear through Release or the sweep. Repair
// kinds need a reviewed operator repair of the named entry.
const (
	JournalHeldPending   = "held_pending"
	JournalHeldPayload   = "held_payload"
	JournalDamaged       = "damaged"
	JournalUnknownEntry  = "unknown_entry"
	JournalUnsafeEntry   = "unsafe_entry"
	JournalUnreadable    = "unreadable_record"
	JournalForeignRecord = "foreign_record"
	JournalMissingIntent = "missing_intent"
	JournalInconsistent  = "inconsistent"
	JournalQuarantine    = "quarantine_full"
	// JournalRepaired refuses a transfer an operator moved, whole, to the
	// quarantine (see Engine.Repair). It is final: neither held nor repairable.
	JournalRepaired = "operator_repaired"
	// JournalTornEntry is reported only by a diagnosis: a provably incomplete
	// entry that the next access of its transfer quarantines by itself.
	JournalTornEntry = "torn_entry"
)

// JournalError names the transfer, the entry and the classification that
// stopped an operation. It matches ErrUncertain, so existing callers keep
// their fail-closed handling.
type JournalError struct {
	TransferID string
	Entry      string
	Kind       string
}

func (e *JournalError) Error() string {
	return "guest file stream journal " + e.Kind + ": transfer " + e.TransferID + " entry " + e.Entry
}
func (e *JournalError) Is(target error) bool { return target == ErrUncertain }

// Held reports a state that Release or the sweep clears without an operator.
func (e *JournalError) Held() bool {
	return e.Kind == JournalHeldPending || e.Kind == JournalHeldPayload || e.Kind == JournalDamaged || e.Kind == JournalTornEntry
}

// IsJournalRepair reports an error that needs a reviewed operator repair.
func IsJournalRepair(err error) bool {
	var j *JournalError
	return errors.As(err, &j) && !j.Held() && j.Kind != JournalRepaired
}

// Repairable reports a JournalError kind Engine.Repair may move to the
// quarantine. Held kinds clear without an operator; quarantine_full needs
// the prune, not another move; operator_repaired is already final.
func Repairable(kind string) bool {
	switch kind {
	case JournalUnknownEntry, JournalUnsafeEntry, JournalUnreadable, JournalForeignRecord, JournalMissingIntent, JournalInconsistent:
		return true
	}
	return false
}

// RecoveryEvidence is written, durably, before an entry leaves the journal.
// It records the entry's size and digest, never its contents.
type RecoveryEvidence struct {
	Version       int       `json:"version"`
	TransferID    string    `json:"transfer_id"`
	Entry         string    `json:"entry"`
	Kind          string    `json:"kind"`
	Size          int64     `json:"size"`
	ContentSHA256 string    `json:"content_sha256"`
	RecordedAt    time.Time `json:"recorded_at"`
}

func (r RecoveryEvidence) valid() bool {
	switch r.Kind {
	case RecoveryTornPending, RecoveryTornRecord, RecoveryAbandonedPending, RecoveryOrphanPayload, RecoveryEmptyTransfer:
	default:
		return false
	}
	return r.Version == 1 && idPattern.MatchString(r.TransferID) && r.Size >= 0 && r.Size <= MaxFileBytes && digestPattern.MatchString(r.ContentSHA256) && !r.RecordedAt.IsZero()
}

// Operator repair (BRW-80). A repair-kind JournalError names an entry the
// engine never writes. Engine.Repair moves exactly that entry, or its whole
// transfer, into the quarantine after durable RepairEvidence, so the machine
// takes new transfers again. Nothing is deleted: the quarantine keeps the
// moved object for QuarantineRetention after the journal no longer holds the
// transfer (see pruneQuarantine).
const (
	RepairVersion        = 1
	RepairActionEntry    = "entry"
	RepairActionTransfer = "transfer"
	// MaxRepairFaults bounds a diagnosis so that it fits one metadata frame.
	MaxRepairFaults = 32
)

// Repair refusals: the request reached the engine but changed nothing.
const (
	RepairNotFound    = "not_found"         // the journal does not hold the transfer
	RepairMismatch    = "diagnosis_changed" // the transfer's current fault is not the target
	RepairEntryAbsent = "entry_absent"      // the fault names an entry not in the transfer
	RepairIDReused    = "repair_id_reused"  // evidence of this repair ID names another target
	RepairObjectMoved = "object_changed"    // the object is not the one the evidence records
	RepairQuarantined = "quarantine_full"   // no room for evidence
)

// JournalFault is the wire form of a JournalError. An entry name that is not
// a plain printable single path component is reported as "" (the whole
// transfer), so every reported fault can be named back exactly.
type JournalFault struct {
	TransferID string `json:"transfer_id,omitempty"`
	Entry      string `json:"entry,omitempty"`
	Kind       string `json:"kind"`
}

func (f JournalFault) valid() bool {
	return (f.TransferID == "" || idPattern.MatchString(f.TransferID)) && (f.Entry == "" || ValidRepairEntry(f.Entry)) && f.Kind != "" && len(f.Kind) <= 32
}

// ValidRepairEntry accepts the entry names an operator may target: one path
// component of 1 to 128 printable ASCII bytes, not "." or "..".
func ValidRepairEntry(name string) bool {
	if len(name) == 0 || len(name) > 128 || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] <= 0x20 || name[i] >= 0x7f || name[i] == '/' {
			return false
		}
	}
	return true
}

// RepairRequest without a target asks for a read-only diagnosis. With one it
// moves the target's entry (Entry set) or whole transfer (Entry "") into the
// quarantine, or with DryRun only reports what it would move. RepairID is the
// operator's stable idempotency key: a retry with the same ID completes or
// reports the same repair, never a second one.
type RepairRequest struct {
	Version  int           `json:"version"`
	RepairID string        `json:"repair_id,omitempty"`
	Target   *JournalFault `json:"target,omitempty"`
	DryRun   bool          `json:"dry_run,omitempty"`
}

func (q RepairRequest) Validate() error {
	if q.Version != RepairVersion {
		return ErrInvalid
	}
	if q.Target == nil {
		if q.RepairID != "" || q.DryRun {
			return ErrInvalid
		}
		return nil
	}
	t := *q.Target
	if !idPattern.MatchString(q.RepairID) || !idPattern.MatchString(t.TransferID) || !Repairable(t.Kind) || t.Entry != "" && !ValidRepairEntry(t.Entry) {
		return ErrInvalid
	}
	return nil
}

// RepairEvidence is written, durably, before an operator repair moves
// anything. It identifies the moved object (type, mode, size, device and
// inode; a digest for a regular file up to MaxFileBytes), never its contents.
type RepairEvidence struct {
	Version       int       `json:"version"`
	RepairID      string    `json:"repair_id"`
	TransferID    string    `json:"transfer_id"`
	Entry         string    `json:"entry,omitempty"`
	Kind          string    `json:"kind"`
	Action        string    `json:"action"`
	Object        string    `json:"object"`
	Mode          uint32    `json:"mode"`
	Size          int64     `json:"size"`
	ContentSHA256 string    `json:"content_sha256,omitempty"`
	Device        uint64    `json:"device"`
	Inode         uint64    `json:"inode"`
	RecordedAt    time.Time `json:"recorded_at,omitempty"`
}

func (r RepairEvidence) valid() bool {
	action := RepairActionEntry
	if r.Entry == "" {
		action = RepairActionTransfer
	}
	switch r.Object {
	case "file", "dir", "symlink", "other":
	default:
		return false
	}
	return r.Version == RepairVersion && idPattern.MatchString(r.RepairID) && idPattern.MatchString(r.TransferID) && (r.Entry == "" || ValidRepairEntry(r.Entry)) && Repairable(r.Kind) && r.Action == action && r.Size >= 0 && (r.ContentSHA256 == "" || digestPattern.MatchString(r.ContentSHA256)) && r.Inode != 0
}

// RepairReport answers a RepairRequest. A diagnosis lists Faults (Truncated
// past MaxRepairFaults). A repair carries the Plan (its evidence), Applied
// when the move is durable, or a Refusal with the transfer's current Faults.
type RepairReport struct {
	Version   int             `json:"version"`
	Faults    []JournalFault  `json:"faults,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
	Plan      *RepairEvidence `json:"plan,omitempty"`
	Applied   bool            `json:"applied,omitempty"`
	Refusal   string          `json:"refusal,omitempty"`
}

// ValidFor binds a report to its request.
func (r RepairReport) ValidFor(q RepairRequest) bool {
	if q.Validate() != nil || r.Version != RepairVersion || len(r.Faults) > MaxRepairFaults {
		return false
	}
	for _, f := range r.Faults {
		if !f.valid() {
			return false
		}
	}
	if q.Target == nil {
		return r.Plan == nil && !r.Applied && r.Refusal == ""
	}
	if r.Truncated {
		return false
	}
	switch r.Refusal {
	case "":
		if r.Plan == nil || !r.Plan.valid() || r.Plan.RepairID != q.RepairID || r.Plan.TransferID != q.Target.TransferID || r.Plan.Entry != q.Target.Entry || r.Plan.Kind != q.Target.Kind {
			return false
		}
		// A dry run reports a plan not yet recorded, or one this repair ID
		// already applied; a repair reports only an applied, recorded move.
		if q.DryRun {
			return r.Applied != r.Plan.RecordedAt.IsZero()
		}
		return r.Applied && !r.Plan.RecordedAt.IsZero()
	case RepairNotFound, RepairMismatch, RepairEntryAbsent, RepairIDReused, RepairObjectMoved, RepairQuarantined:
		return r.Plan == nil && !r.Applied
	}
	return false
}
