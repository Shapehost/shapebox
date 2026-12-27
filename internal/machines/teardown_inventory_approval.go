package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Independently verified SHA-256 digests of the original completed installation.
// DATA identifies the original locked directory and host. Enrollment covers
// the reconciled reservation, redemption and selected qualification. These
// inputs must come from the trusted scope source on every refresh.
type teardownInstallationPins struct {
	PlanFile, Intent, Complete, DataIdentity, Enrollment [32]byte
}

func (p teardownInstallationPins) valid() bool {
	zero := [32]byte{}
	return p.PlanFile != zero && p.Intent != zero && p.Complete != zero && p.DataIdentity != zero && p.Enrollment != zero
}

// Pins are supplied by the trusted control plane, never decoded from an
// approval. The requester is one of two independently authenticated admins.
type teardownExportPins struct {
	Scope       teardownReviewScope
	SecondAdmin string
	Keys        [2][ed25519.PublicKeySize]byte
	Tip         teardownAssignmentAnchor
}

const teardownExportDomain = "shapebox/teardown-export-approval/v2\x00"

func (p teardownExportPins) valid() bool {
	scope := p.Scope
	if !scope.valid() || !scope.Installation.valid() || !reviewIdentity.MatchString(p.SecondAdmin) || scope.Actor == p.SecondAdmin ||
		p.Keys[0] == p.Keys[1] || !p.Tip.WithinReviewLimit() || p.Tip.Seq >= audit.MaxAssignmentRows || p.Tip.Hash == [32]byte{} ||
		p.Tip.NodeID != scope.NodeID || p.Tip.GenerationSHA256 != scope.GenerationSHA256 || p.Tip.InstallPlanSHA256 != scope.InstallPlanSHA256 {
		return false
	}
	for _, key := range p.Keys {
		if key == [32]byte{} || key == scope.Key {
			return false
		}
	}
	return true
}

type teardownApprovalStatement struct {
	Pins                             teardownExportPins
	AssignmentsSHA256                string
	InventorySHA256, SignatureSHA256 [32]byte
}

func (p teardownExportPins) statement(review teardownAssignmentReview) ([]byte, error) {
	if !p.valid() {
		return nil, ErrUnauthorized
	}
	// Paired-only histories have no assignment head. Both modes require
	// the independent audit tip, and any assignment review must use it too.
	if h := review.head; h != (verifiedAssignmentHead{}) && (h.Anchor != p.Tip || !commandHash.MatchString(h.AssignmentsSHA256)) {
		return nil, ErrConflict
	}
	b, err := json.Marshal(teardownApprovalStatement{
		Pins: p, AssignmentsSHA256: review.head.AssignmentsSHA256,
		InventorySHA256: sha256.Sum256(review.inventory.Body), SignatureSHA256: sha256.Sum256(review.inventory.Signature),
	})
	if err != nil {
		return nil, err
	}
	return append([]byte(teardownExportDomain), b...), nil
}

// Keep only the signed event bindings across witness callbacks.
type approvedTeardownExport struct {
	// Additional issuer-only comparison, set only for a qualified challenge.
	qualified                          *qualifiedPlanReview
	pins                               teardownExportPins
	inventory, approval, qualification string
	issued, expires                    int64
}

func (p teardownExportPins) verify(review teardownAssignmentReview, approvals [2][]byte) (*approvedTeardownExport, error) {
	inv, scope := review.inventory, p.Scope
	if len(inv.Body) > 4<<20 || len(inv.Signature) != ed25519.SignatureSize {
		return nil, ErrConflict
	}
	statement, err := p.statement(review)
	if err != nil {
		return nil, err
	}
	for i, key := range p.Keys {
		if !ed25519.Verify(key[:], statement, approvals[i]) {
			return nil, ErrUnauthorized
		}
	}
	var c teardownproof.Claims
	if !ed25519.Verify(scope.Key[:], inv.Body, inv.Signature) || json.Unmarshal(inv.Body, &c) != nil ||
		c.Kind != teardownproof.Kind || c.Actor != scope.Actor || c.NodeID != scope.NodeID || c.InstallPlanSHA256 != scope.InstallPlanSHA256 ||
		c.Generation.SHA256() != scope.GenerationSHA256 || c.Challenge != scope.Challenge || c.Snapshot != scope.Snapshot || c.QualificationChallengeID != scope.QualificationChallengeID ||
		c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > 300 {
		return nil, ErrConflict
	}
	// One approval pair covers one installation. Signatures over the
	// envelope cannot make a missing or foreign owner part of that scope.
	// These labels still require independent local attribution and a fresh
	// reconstruction of the entire inventory before release.
	if len(c.Machines) == 0 || len(c.Machines) > 1024 {
		return nil, ErrConflict
	}
	// Match the node's terminal owner checks. A machine that never
	// restarted can have the same owner and head. Neither operation
	// may belong to another row, even in the opposite role.
	machines := make(map[string]bool, len(c.Machines))
	operations := make(map[string]bool, len(c.Machines)*2)
	for _, machine := range c.Machines {
		e := machine.Evidence
		o := e.Owner
		if machine.NodeID != scope.NodeID || machine.InstallPlanSHA256 != scope.InstallPlanSHA256 ||
			!machine.Deleted || !machine.ReservationReleased || e.GenerationSHA256 != scope.GenerationSHA256 ||
			!commandID.MatchString(o.OwnerOperationID) || !commandID.MatchString(o.ProjectID) || !commandID.MatchString(o.MachineID) ||
			!commandID.MatchString(e.HeadOperationID) || !commandHash.MatchString(e.StopSHA256) || !commandHash.MatchString(e.DeleteSHA256) ||
			machines[o.MachineID] || operations[o.OwnerOperationID] || operations[e.HeadOperationID] {
			return nil, ErrConflict
		}
		machines[o.MachineID] = true
		operations[o.OwnerOperationID] = true
		operations[e.HeadOperationID] = true
	}
	digest, approval := sha256.Sum256(inv.Body), sha256.Sum256(statement)
	return &approvedTeardownExport{pins: p, inventory: hex.EncodeToString(digest[:]), approval: hex.EncodeToString(approval[:]), qualification: c.QualificationReceiptSHA256, issued: c.IssuedAt, expires: c.ExpiresAt}, nil
}

// Private final release check for a completed internal journal or witnessed
// assignment review. No transport is installed. Keep the candidate private
// until both signatures verify and the scoped disclosure event commits.
func (s *Store) releaseTeardownExport(ctx context.Context, p teardownExportPins, review teardownAssignmentReview, approvals [2][]byte) (*teardownSignedReview, error) {
	released, _, err := s.releaseTeardownExportWindow(ctx, p, review, approvals)
	return released, err
}

// Only the intersected time bounds leave the audit transaction. The
// successor reader needs neither session identifiers nor credentials.
type teardownReleaseWindow struct{ start, end time.Time }

func (w teardownReleaseWindow) liveAt(ctx context.Context, now time.Time) bool {
	if ctx == nil || ctx.Err() != nil || now.Before(w.start) || !now.Before(w.end) {
		return false
	}
	deadline, bounded := ctx.Deadline()
	return !bounded || now.Before(deadline)
}

// Keep the original signed review intact. Session expiry and authentication
// age can further shorten the time available for the committed handoff.
func (s *Store) releaseTeardownExportWindow(ctx context.Context, p teardownExportPins, review teardownAssignmentReview, approvals [2][]byte) (*teardownSignedReview, teardownReleaseWindow, error) {
	var zero teardownReleaseWindow
	if ctx == nil || s == nil || s.db == nil || assignmentReviewExpired(ctx) || len(review.inventory.Body) > 4<<20 || len(review.inventory.Signature) != ed25519.SignatureSize {
		return nil, zero, ErrConflict
	}
	scope := p.Scope
	review.inventory = teardownSignedReview{Body: bytes.Clone(review.inventory.Body), Signature: bytes.Clone(review.inventory.Signature)}
	inv := review.inventory
	approved, err := p.verify(review, approvals)
	if err != nil {
		return nil, zero, err
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(approved.expires, 0))
	defer cancel()
	// Waiting for approvals can outlast the original observations. Rebuild
	// the exact signed bytes from a fresh read, including assignment coverage.
	body, err := s.teardownInventoryBody(ctx, scope, review.head, approved.issued, approved.expires, nil)
	if err != nil {
		return nil, zero, err
	}
	if !bytes.Equal(body, inv.Body) || !teardownExportLive(ctx, approved.issued, approved.expires, time.Now().Unix()) {
		return nil, zero, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, zero, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return nil, zero, err
	}
	if err = pinTeardownInventory(ctx, tx, scope.Schema); err != nil {
		return nil, zero, err
	}
	for _, actor := range []string{scope.Actor, p.SecondAdmin} {
		if err = admin(ctx, tx, actor); err != nil {
			return nil, zero, err
		}
	}
	start, end, err := approved.lockSessions(ctx, tx, approvals)
	if err != nil {
		return nil, zero, err
	}
	var node string
	if err = tx.QueryRowContext(ctx, "SELECT node_id FROM node_capacities WHERE node_id=$1 AND maintenance AND NOT drain_only FOR SHARE", scope.NodeID).Scan(&node); err != nil {
		return nil, zero, ErrConflict
	}
	// The committed audit event consumes both approvals. A session override
	// can acknowledge it before WAL is durable even on a synchronous cluster.
	var durable bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('fsync')='on'
 AND pg_catalog.current_setting('full_page_writes')='on'
 AND pg_catalog.current_setting('synchronous_commit') IN ('on','remote_apply')`).Scan(&durable); err != nil || !durable {
		return nil, zero, ErrConflict
	}

	window := teardownReleaseWindow{start: start, end: end}
	if !window.liveAt(ctx, time.Now()) {
		return nil, zero, ErrConflict
	}
	event := audit.Admin(scope.Actor, "node.inventory.export", audit.OutcomeSucceeded).Target("", scope.NodeID).Operation(scope.Challenge).
		With("second_admin_id", p.SecondAdmin, "install_plan_sha256", scope.InstallPlanSHA256, "inventory_sha256", approved.inventory, "approval_sha256", approved.approval).
		WithExpectedHead(scope.Schema, p.Tip.Seq, p.Tip.Hash).WithCommitWindow(start, end)
	if err = audit.RecordAndCommit(ctx, tx, event); err != nil {
		return nil, zero, err
	}
	if !window.liveAt(ctx, time.Now()) {
		return nil, zero, ErrConflict
	}
	return &inv, window, nil
}
