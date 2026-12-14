package checkpointpublication

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// AuthorityRecord summarizes one retained action on the source. Only an
// explicitly non-executing grant can close by expiry alone. An accepted
// result must establish that no later incarnation ran from the checkpoint.
type AuthorityRecord struct {
	ID, MachineID, NodeID, Kind    string
	IssuedAt, ExpiresAt, SettledAt time.Time
	AcceptedResultSHA256           string
	NoLaterExecution               bool
}

// SourceHistory must describe the same admission read as the intent.
// ActionCount is the independent count before retrieving retained rows.
type SourceHistory struct {
	Source                                        ClassMember
	MachineID, IntentNonce                        string
	ObservedAt                                    time.Time
	ActionCount                                   int
	CurrentCheckpointID, MachineState, Durability string
	Consumed, Reachable, SuspendExitVerified      bool
	Complete, IssuanceClosed, LifecycleSettled    bool
	Actions                                       []AuthorityRecord
	// CP observations, including rejected old-boot requests. These cannot
	// restore authority. An inconsistent history always requires review.
	OldBootAfterIntent, ConflictingFence, TransferAlreadyStarted bool
}

func (h SourceHistory) closed(i FenceIntent) error {
	if h.Source != i.Source || h.MachineID != i.MachineID || h.IntentNonce != i.Nonce || !h.ObservedAt.Equal(i.CheckedAt) {
		return ErrFenceContradicted
	}
	if h.ActionCount != len(h.Actions) {
		return ErrAmbiguous
	}
	if h.MachineState != "suspended" || h.CurrentCheckpointID != i.CheckpointID {
		return ErrNotCurrent
	}
	if h.Consumed {
		return ErrConsumed
	}
	if h.Durability != "durable" {
		return ErrNotDurable
	}
	if h.OldBootAfterIntent || h.ConflictingFence {
		return ErrFenceContradicted
	}
	if !h.SuspendExitVerified || !h.Complete || !h.IssuanceClosed || !h.LifecycleSettled {
		return ErrAmbiguous
	}
	seen := make(map[string]bool, len(h.Actions))
	for _, a := range h.Actions {
		if !acknowledgementID.MatchString(a.ID) || seen[a.ID] || a.MachineID != i.MachineID || a.NodeID != i.Source.NodeID || a.IssuedAt.IsZero() || a.IssuedAt.After(i.ClosedAt) || !a.ExpiresAt.After(a.IssuedAt) {
			return ErrFenceContradicted
		}
		seen[a.ID] = true
		switch a.Kind {
		case "non_execution":
			if a.AcceptedResultSHA256 == "" && a.SettledAt.IsZero() && !a.ExpiresAt.After(i.ClosedAt) {
				continue
			}
		case "resume", "transition", "cold", "recovery":
		default:
			return ErrAmbiguous
		}
		if !a.NoLaterExecution || !publicationDigest.MatchString(a.AcceptedResultSHA256) || a.SettledAt.Before(a.IssuedAt) || a.SettledAt.After(i.ClosedAt) {
			return ErrAmbiguous
		}
	}
	return nil
}

// RelinquishEvidence represents an independently authenticated helper
// receipt. The pre-transfer receipt binds the operation, never an attempt.
type RelinquishEvidence struct {
	// These are the observed record and independent pins from the planned
	// operation and its accepted result, not digests computed by the reader.
	Ownership                                                                               checkpoint.Ownership
	OwnershipSHA256, CommandSHA256, RuntimeAbsenceSHA256                                    string
	Source                                                                                  ClassMember
	MachineID, CheckpointID, OperationID, GenerationSHA256                                  string
	LocalManifestSHA256, DurableManifestSHA256, ReceiptSHA256                               string
	AcceptedAt                                                                              time.Time
	Authenticated, OwnerLocked, SourceExited, NoResumeClaim, NoRuntime, DurablyRelinquished bool
}

func (r RelinquishEvidence) check(i FenceIntent) error {
	if !i.RevokedAt.IsZero() || !acknowledgementID.MatchString(i.RelinquishOperationID) || r.OperationID != i.RelinquishOperationID ||
		r.Source != i.Source || r.MachineID != i.MachineID || r.CheckpointID != i.CheckpointID || r.GenerationSHA256 != i.GenerationSHA256 ||
		r.LocalManifestSHA256 != i.LocalManifestSHA256 || r.DurableManifestSHA256 != i.DurableManifestSHA256 || !i.afterIntent(r.AcceptedAt) {
		return ErrFenceContradicted
	}
	if !r.NoResumeClaim || !r.NoRuntime {
		return ErrAmbiguous
	}
	if !r.Authenticated || !r.OwnerLocked || !r.SourceExited || !r.DurablyRelinquished || !publicationDigest.MatchString(r.ReceiptSHA256) {
		return ErrRelinquishRequired
	}
	return nil
}

// FenceEvidence limits the offline comparison to locally defined evidence.
type FenceEvidence interface{ check(FenceIntent) error }

// CheckSourceFence checks one supplied pre-admission history offline.
// The caller supplies independent pins and verified facts. Success cannot
// revoke a credential, authenticate a receipt, fence a host or launch a VM.
func CheckSourceFence(m checkpoint.Manifest, pin string, i FenceIntent, h SourceHistory, evidence FenceEvidence) error {
	if !i.matches(m, pin) {
		return ErrFenceContradicted
	}
	if err := h.closed(i); err != nil {
		return err
	}
	if h.Reachable {
		r, ok := evidence.(RelinquishEvidence)
		if !ok {
			return ErrRelinquishRequired
		}
		if h.TransferAlreadyStarted {
			return ErrFenceContradicted
		}
		if err := r.check(i); err != nil {
			return err
		}
		o := r.Ownership
		recorded := o.Relinquishment
		if !o.ValidFor(m) || recorded == nil || checkpoint.OwnershipSHA256(o) != r.OwnershipSHA256 ||
			recorded.CommandSHA256 != r.CommandSHA256 || recorded.RuntimeAbsenceSHA256 != r.RuntimeAbsenceSHA256 ||
			recorded.OperationID != i.RelinquishOperationID || recorded.DurableManifestSHA256 != pin {
			return ErrFenceContradicted
		}
		return nil
	}
	if i.RevokedAt.IsZero() || i.RevokedAt.After(i.CheckedAt) {
		return ErrFenceRequired
	}
	if i.RelinquishOperationID != "" {
		return ErrFenceContradicted
	}
	switch e := evidence.(type) {
	case PowerEvidence:
		return e.check(i)
	case BootEvidence:
		return e.check(i)
	default:
		return ErrFenceRequired
	}
}
