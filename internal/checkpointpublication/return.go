package checkpointpublication

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

var ErrReturnEvidence = errors.New("checkpoint_return_evidence_required")

// ReturnReview is a control-plane observation after the planned source
// fence closed. These timestamps all come from the control plane. The
// collector's wall clock never orders admission events.
type ReturnReview struct {
	Source                                                               ClassMember
	CheckpointID, SourceFenceSHA256, CollectionSHA256, ClassSHA256, Pool string
	CollectionAcceptedAt, RequalifiedAt, CheckedAt                       time.Time
	AuditedAdmin, Current, NoLiveAttempt, MarkerAbsent, Unconsumed       bool
}

// ReturnCollectionSHA256 pins the complete local result, including the
// release operation. A digest alone establishes no acceptance or freshness.
func ReturnCollectionSHA256(r checkpoint.RelinquishedCollectionReceipt) string {
	if !r.Valid() {
		return ""
	}
	b, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(append([]byte("shapebox/return-collection/v1\x00"), b...))
	return hex.EncodeToString(hash[:])
}

// CheckReturnEvidence checks the one-host exception in §3.2 offline.
// The caller supplies the original fence history, independently verified
// release command, current store lookup and audited review. Success never
// grants a claim or replaces a transactional check at admission.
func CheckReturnEvidence(m checkpoint.Manifest, pin, platform, pool string, t ClassTarget, i FenceIntent, h SourceHistory, r RelinquishEvidence, a checkpoint.RelinquishedCollectionAuthority, receipt checkpoint.RelinquishedCollectionReceipt, v ReturnReview) error {
	if err := CheckSourceFence(m, pin, i, h, r); err != nil {
		return err
	}
	class, err := targetClass(m, platform, pool, t.Member)
	if err != nil {
		return err
	}
	if t.Member != i.Source || v.Source != i.Source {
		return ErrSourceHost
	}
	if err = checkObservedClass(class, t); err != nil {
		return err
	}
	if err = checkTargetEligibility(pool, t); err != nil {
		return err
	}
	if !a.ValidFor(m, r.Ownership) || receipt.Authority != a || !receipt.Manifest.Equal(m) ||
		v.CollectionSHA256 == "" || v.CollectionSHA256 != ReturnCollectionSHA256(receipt) ||
		v.SourceFenceSHA256 != a.SourceFenceSHA256 || v.CheckpointID != i.CheckpointID ||
		v.ClassSHA256 != class.SHA256() || v.Pool != pool || !v.AuditedAdmin || !v.Current ||
		!v.CollectionAcceptedAt.After(i.CheckedAt) || !v.RequalifiedAt.After(v.CollectionAcceptedAt) || v.CheckedAt.Before(v.RequalifiedAt) {
		return ErrReturnEvidence
	}
	if !v.Unconsumed || !v.MarkerAbsent {
		return ErrConsumed
	}
	if !v.NoLiveAttempt {
		return ErrAmbiguous
	}
	return nil
}
