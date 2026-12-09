package hostruntime

import (
	"fmt"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Reasons a version 2 collection's resume disposal reference is not bound to
// the exact typed disposal receipt that produced it. They are part of the
// diagnostic contract: tests pin each reason, so weakening any one check
// changes the reported reason and fails a named test.
const (
	DisposalBindingInvalidReferences = "invalid_references"
	DisposalBindingDuplicated        = "duplicated"
	DisposalBindingMissing           = "missing"
	DisposalBindingExtra             = "extra"
	DisposalBindingInvalidReceipt    = "invalid_receipt"
	DisposalBindingForeign           = "foreign"
	DisposalBindingStale             = "stale"
	DisposalBindingSubstituted       = "substituted"
)

// ResumeDisposalBindingRefusal names the first reference (Index, in ownership
// order; -1 for the whole set) that is not bound to its typed receipt.
type ResumeDisposalBindingRefusal struct {
	Index  int
	Reason string
}

func (e *ResumeDisposalBindingRefusal) Error() string {
	return fmt.Sprintf("resume disposal reference %d not bound to its typed receipt: %s", e.Index, e.Reason)
}

// BindResumeDisposalReceipts proves that refs are, in ownership order, exactly
// the store references of the given typed disposal receipts for the checkpoint
// m (pinned by its manifest digest), resumed under profile, whose ownership o
// names the retired attempts. The store alone only checks chain integrity
// (ResumeDisposalsValidFor); it cannot see a receipt. Every privileged reader
// of a version 2 collection (the reboot inventory and the control plane) calls
// this with the receipts it independently authenticated.
//
// Receipt i must be the one disposal of retired attempt i:
//   - its own command and preparation are valid (invalid_receipt);
//   - it disposes a retirement of this checkpoint and owner profile, never of
//     another checkpoint, owner or lineage (foreign);
//   - its retirement is exactly ownership attempt i, not an earlier or other
//     retirement of the same resume (stale);
//   - refs[i] is exactly its StoreDisposal: operation, retirement digest,
//     receipt digest and completion time (substituted).
//
// No receipt, attempt or disposal operation may appear twice (duplicated), and
// every reference needs exactly one receipt (missing, extra).
func BindResumeDisposalReceipts(m checkpoint.Manifest, profile string, o checkpoint.Ownership, refs []checkpoint.ResumeRetirementDisposalReference, receipts []CheckpointResumeDisposalResult) error {
	if !checkpoint.ResumeDisposalsValidFor(m, o, refs) {
		return &ResumeDisposalBindingRefusal{Index: -1, Reason: DisposalBindingInvalidReferences}
	}
	seen := map[string]bool{}
	for i, r := range receipts {
		for _, key := range []string{"receipt\x00" + snapshotHash(r), "operation\x00" + r.Command.OperationID, "attempt\x00" + r.Command.Retirement.Command.Resume.Identity.OperationID} {
			if seen[key] {
				return &ResumeDisposalBindingRefusal{Index: i, Reason: DisposalBindingDuplicated}
			}
			seen[key] = true
		}
	}
	if len(receipts) != len(refs) {
		reason := DisposalBindingMissing
		if len(receipts) > len(refs) {
			reason = DisposalBindingExtra
		}
		return &ResumeDisposalBindingRefusal{Index: min(len(receipts), len(refs)), Reason: reason}
	}
	pin := m.SHA256()
	for i, r := range receipts {
		if !r.ValidFor(r.Command) {
			return &ResumeDisposalBindingRefusal{Index: i, Reason: DisposalBindingInvalidReceipt}
		}
		resume := r.Command.Retirement.Command.Resume
		if resume.Manifest.CheckpointID != m.CheckpointID || resume.ManifestSHA256 != pin || resume.ProfileSHA256 != profile {
			return &ResumeDisposalBindingRefusal{Index: i, Reason: DisposalBindingForeign}
		}
		if r.Command.Retirement.StoreRetirement().SHA256() != o.RetiredAttempts[i].SHA256() {
			return &ResumeDisposalBindingRefusal{Index: i, Reason: DisposalBindingStale}
		}
		if refs[i] != r.StoreDisposal() {
			return &ResumeDisposalBindingRefusal{Index: i, Reason: DisposalBindingSubstituted}
		}
	}
	return nil
}

// BindCollectionResumeDisposals binds a collection command's references to the
// typed receipts. A version 1 collection has no references and accepts no
// receipt, exactly as before.
func BindCollectionResumeDisposals(c CheckpointCollectCommand, receipts []CheckpointResumeDisposalResult) error {
	if !c.Valid() {
		return &ResumeDisposalBindingRefusal{Index: -1, Reason: DisposalBindingInvalidReferences}
	}
	if c.Version == 1 {
		if len(receipts) != 0 {
			return &ResumeDisposalBindingRefusal{Index: 0, Reason: DisposalBindingExtra}
		}
		return nil
	}
	return BindResumeDisposalReceipts(c.Target.Manifest, c.ProfileSHA256, *c.Resume.Command.RetryOwnership, c.ResumeDisposals, receipts)
}

// BindCollectionResultResumeDisposals binds a completed collection. ValidFor
// already requires the store receipt to carry the command's references, each
// naming the same retired attempt digest, so binding the command binds both.
func BindCollectionResultResumeDisposals(r CheckpointCollectResult, receipts []CheckpointResumeDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return &ResumeDisposalBindingRefusal{Index: -1, Reason: DisposalBindingInvalidReferences}
	}
	return BindCollectionResumeDisposals(r.Command, receipts)
}
