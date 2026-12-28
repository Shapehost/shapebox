package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private witnessed preview only. Pin the full result of the independent
// chain review, including the assignment digest. The v1 witness signs only
// the anchor, so a valid reply alone cannot authenticate that digest.
type inventoryWitness struct {
	// Both pins come from independent custody, never the signed inventory.
	checkpointSHA256 string
	readCheckpoint   func(context.Context, []byte) (int, error)
	key              ed25519.PublicKey
	fetch            func(context.Context, string, [32]byte) (teardownproof.AssignmentAnchor, []byte, error)
}

// The locked preview chooses its own authority source. An unwitnessed
// observation is sufficient only when the journal and warm manifests
// identify every owner. pairedAssignmentsMatch checks that exact set.
type inventoryReview struct {
	observe       func(context.Context) (inventoryAuthority, error)
	witness       *inventoryWitness
	revalidation  *inventoryRevalidation
	pairedRefresh *pairedInventoryRevalidation
	// Direct paired observations need only independently pinned qualification.
	// An external authority reader and this mode are mutually exclusive.
	pairedQualification func(context.Context) (inventoryQualification, error)
}

func (r inventoryReview) hasSource() bool {
	if r.pairedQualification != nil {
		return r.observe == nil && r.pairedRefresh != nil && r.witness == nil && r.revalidation == nil
	}
	return r.observe != nil
}

// Keep the verified bytes themselves. Re-encoding the preview would lose
// the signed machine and snapshot evidence. The checkpoint digest is from
// the independent witness configuration, never the signed body.
type verifiedInventory struct {
	assignmentAuthority teardownproof.Revalidation
	pairedAuthority     teardownproof.PairedRevalidation
	pairedObservation   inventoryAuthority
	responseKey         [ed25519.PublicKeySize]byte
	paired              bool
	preview             inventoryPreview
	signed              inventoryExport
	checkpointSHA256    string
}

func (r inventoryReview) verify(ctx context.Context, signed inventoryExport, local inventoryObservation, read inventoryPairedReader, recheck func() bool) (verifiedInventory, error) {
	return r.verifyHistory(ctx, signed, local, inventoryWalk{paired: read}, recheck)
}

func (r inventoryReview) verifyHistory(ctx context.Context, signed inventoryExport, local inventoryObservation, walk inventoryWalk, recheck func() bool) (verifiedInventory, error) {
	if ctx == nil || !r.hasSource() || (walk.paired == nil) == (walk.ordinary == nil) || recheck == nil || len(signed.Body) > 4<<20 || len(signed.Signature) != ed25519.SignatureSize {
		return verifiedInventory{}, errInventoryPreview
	}
	// Pin the input across authority callbacks that may reuse buffers.
	signed.Body = bytes.Clone(signed.Body)
	signed.Signature = bytes.Clone(signed.Signature)
	// The unverified expiry can only narrow the independent deadline.
	// verifyInventoryPreview authenticates the complete canonical body.
	var window struct {
		IssuedAt, ExpiresAt        int64
		QualificationReceiptSHA256 string
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || deadline.After(time.Now().Add(5*time.Minute)) || json.Unmarshal(signed.Body, &window) != nil || deadline.After(time.Unix(window.ExpiresAt, 0)) {
		return verifiedInventory{}, errInventoryPreview
	}
	expired := func() bool { return ctx.Err() != nil || !time.Now().Before(deadline) }
	source := func() (inventoryAuthority, error) {
		if expired() {
			return inventoryAuthority{}, errInventoryPreview
		}
		current, err := r.observe(ctx)
		if err != nil || expired() || current.OrdinaryAssignments != (teardownproof.AssignmentHead{}) {
			return inventoryAuthority{}, errInventoryPreview
		}
		return current, nil
	}
	if r.revalidation != nil && r.witness == nil {
		return verifiedInventory{}, errInventoryPreview
	}
	var result verifiedInventory
	if r.pairedRefresh != nil {
		v := *r.pairedRefresh
		e := v.expected
		if walk.paired == nil || r.witness != nil || r.revalidation != nil ||
			!inventoryKeyPresent(v.key) || v.fetch == nil || bytes.Equal(v.key, e.InventoryKey[:]) ||
			e.NodeID != local.NodeID || e.InstallPlanSHA256 != local.InstallPlanSHA256 || e.GenerationSHA256 != local.AcceptedGenerationSHA256 ||
			e.IssuedAt != window.IssuedAt || e.ExpiresAt != window.ExpiresAt || e.QualificationReceiptSHA256 != window.QualificationReceiptSHA256 ||
			e.ExportSHA256 != FileSHA256(signed.Body) {
			return verifiedInventory{}, errInventoryPreview
		}
		// Keep the response key and approval fixed across all three walks.
		v.key = bytes.Clone(v.key)
		result.pairedAuthority = e
		result.responseKey = [ed25519.PublicKeySize]byte(v.key)
		walk.pairedRefreshKey = base64.RawURLEncoding.EncodeToString(v.key)
		observe := source
		source = func() (inventoryAuthority, error) {
			var current inventoryAuthority
			var err error
			if r.pairedQualification != nil {
				if expired() {
					return inventoryAuthority{}, errInventoryPreview
				}
				q, readErr := r.pairedQualification(ctx)
				if readErr != nil {
					return inventoryAuthority{}, errInventoryPreview
				}
				current, err = v.observe(ctx, q, nil)
			} else {
				current, err = observe()
				if err == nil {
					current, err = v.refresh(ctx, current)
				}
			}
			if err != nil {
				return inventoryAuthority{}, errInventoryPreview
			}
			result.pairedObservation = current
			return current, nil
		}
	}
	var checkpointSHA256 string
	var confirmCheckpoint func() bool
	if r.witness != nil {
		// Snapshot the callbacks and key before any observation can reuse them.
		w := *r.witness
		checkpointSHA256 = w.checkpointSHA256
		if !inventoryKeyPresent(w.key) {
			return verifiedInventory{}, errInventoryPreview
		}
		w.key = bytes.Clone(w.key)
		// Pass the same pinned witness key to the installed trust check,
		// even if a callback later reuses the caller's key buffer.
		walk.witnessKey = base64.RawURLEncoding.EncodeToString(w.key)
		observe := r.observe
		var initial teardownproof.AssignmentHead
		if r.revalidation != nil {
			v := *r.revalidation
			e := v.expected
			if !v.pinResponse(signed.Signature, checkpointSHA256) || bytes.Equal(v.key, w.key) || bytes.Equal(v.key, e.InventoryKey[:]) ||
				e.IssuedAt != window.IssuedAt || e.ExpiresAt != window.ExpiresAt || e.QualificationReceiptSHA256 != window.QualificationReceiptSHA256 ||
				e.ExportSHA256 != FileSHA256(signed.Body) {
				return verifiedInventory{}, errInventoryPreview
			}
			result.assignmentAuthority = e
			result.responseKey = [ed25519.PublicKeySize]byte(v.key)
			walk.revalidationKey = base64.RawURLEncoding.EncodeToString(v.key)
			observe = func(ctx context.Context) (inventoryAuthority, error) {
				current, err := r.observe(ctx)
				if err != nil {
					return inventoryAuthority{}, errInventoryPreview
				}
				return v.refresh(ctx, current, initial)
			}
		}
		check := func() bool {
			if expired() {
				return false
			}
			head, err := teardownproof.ReadAssignmentCheckpoint(ctx, w.readCheckpoint, w.checkpointSHA256, local.NodeID, local.InstallPlanSHA256, local.AcceptedGenerationSHA256)
			if err != nil || expired() {
				return false
			}
			if initial == (teardownproof.AssignmentHead{}) {
				initial = head
			}
			return head == initial
		}
		// verifyInventoryPreview snapshots the decision and owner receipts
		// before the first callback. Do not read the checkpoint any earlier.
		source = func() (inventoryAuthority, error) {
			if !check() {
				return inventoryAuthority{}, errInventoryPreview
			}
			return w.source(ctx, observe, initial)()
		}
		// Recheck the file after the last complete local comparison.
		confirmCheckpoint = check
	}
	// The independent review deadline may precede the signed expiry.
	// Do not start the last walk if rebuilding the plan exhausted it.
	boundedRecheck := func() bool { return !expired() && recheck() && !expired() }
	preview, err := verifyHistoryPreview(signed, source, local, time.Now, walk, boundedRecheck, confirmCheckpoint)
	if err != nil || expired() {
		return verifiedInventory{}, errInventoryPreview
	}
	result.paired, result.preview, result.signed, result.checkpointSHA256 = walk.paired != nil, preview, signed, checkpointSHA256
	return result, nil
}

// Use as the source for comparePairedInventoryLocked. Each observation
// challenges the witness separately, before each of the three local walks.
// Both callbacks must honor the caller's review deadline.
func (w inventoryWitness) source(ctx context.Context, observe func(context.Context) (inventoryAuthority, error), head teardownproof.AssignmentHead) inventoryAuthoritySource {
	w.key = bytes.Clone(w.key)
	return func() (inventoryAuthority, error) {
		var zero inventoryAuthority
		a := head.Anchor
		if ctx == nil || observe == nil || w.fetch == nil || !inventoryKeyPresent(w.key) ||
			!nodeID.MatchString(a.NodeID) || !hexDigest.MatchString(a.InstallPlanSHA256) || !hexDigest.MatchString(a.GenerationSHA256) ||
			!a.WithinReviewLimit() || a.Hash == [32]byte{} || !hexDigest.MatchString(head.AssignmentsSHA256) {
			return zero, errInventoryPreview
		}
		// Timer cancellation may lag the deadline. Check both before the
		// callbacks and before accepting their results.
		deadline, ok := ctx.Deadline()
		expired := func() bool { return ctx.Err() != nil || !time.Now().Before(deadline) }
		if !ok || expired() {
			return zero, errInventoryPreview
		}
		current, err := observe(ctx)
		if err != nil || expired() || current.OrdinaryAssignments != head ||
			current.NodeID != a.NodeID || current.InstallPlanSHA256 != a.InstallPlanSHA256 ||
			!current.PlatformAdmin || current.Disabled || !current.independentKeys() ||
			bytes.Equal(current.PublicKey, w.key) ||
			current.Qualification.ExecutionPublicKey == base64.RawURLEncoding.EncodeToString(w.key) {
			return zero, errInventoryPreview
		}
		current.PublicKey = bytes.Clone(current.PublicKey)
		var nonce [32]byte
		rand.Read(nonce[:])
		tip, sig, err := w.fetch(ctx, a.NodeID, nonce)
		if err != nil || tip != a || expired() {
			return zero, errInventoryPreview
		}
		// Match the control plane's private assignmentHeadDomain encoding.
		body, err := json.Marshal(tip)
		message := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
		if err != nil || !ed25519.Verify(w.key, append(message, body...), sig) || expired() {
			return zero, errInventoryPreview
		}
		return current, nil
	}
}
