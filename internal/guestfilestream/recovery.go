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
	return e.Kind == JournalHeldPending || e.Kind == JournalHeldPayload || e.Kind == JournalDamaged
}

// IsJournalRepair reports an error that needs a reviewed operator repair.
func IsJournalRepair(err error) bool {
	var j *JournalError
	return errors.As(err, &j) && !j.Held()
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
