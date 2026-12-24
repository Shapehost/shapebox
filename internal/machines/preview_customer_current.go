package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// The key, minimum invalidated generation and fetcher must come from the independently retained operator
// configuration. The request and the restored database cannot select them.
// The authority receives only a nonce, never a proposed decision.
type customerAuthority struct {
	Key                   [32]byte
	MinimumInvalidThrough int64
	Fetch                 func(context.Context, [32]byte) (customerApproval, []byte, error)
}

// customerProofCurrent requires a fresh operator decision between two
// reads. Never hold a transaction or project lock across external I/O.
// This is an instantaneous check, not a lease for future traffic.
func (s *Store) customerProofCurrent(ctx context.Context, authority customerAuthority, a customerPreviewAssignment, b customerReservation, receipt [32]byte, project, origin string, generation int64) bool {
	if ctx == nil || ctx.Err() != nil || authority.Key == [32]byte{} || authority.Fetch == nil ||
		authority.MinimumInvalidThrough < 0 || generation <= authority.MinimumInvalidThrough {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !s.customerProofMatches(ctx, a, b, receipt, project, origin, generation) {
		return false
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	decision, sig, err := authority.Fetch(ctx, nonce)
	if err != nil || ctx.Err() != nil {
		return false
	}
	want := customerApproval{Installation: a.Installation, Project: project, BindingID: b.BindingID,
		Generation: generation, Assignment: a.commitment(b.BindingID), Receipt: receipt}
	if !authority.accepts(nonce, want, decision, sig) || ctx.Err() != nil {
		return false
	}
	return s.customerProofMatches(ctx, a, b, receipt, project, origin, generation) && ctx.Err() == nil
}

// The operator may have advanced the floor since the client started.
// Match every other field to the locally reviewed scope and receipt.
func (authority customerAuthority) accepts(nonce [32]byte, want, got customerApproval, sig []byte) bool {
	if authority.Key == [32]byte{} || authority.MinimumInvalidThrough < 0 || got.InvalidThrough < authority.MinimumInvalidThrough {
		return false
	}
	want.InvalidThrough = got.InvalidThrough
	if got != want {
		return false
	}
	msg, err := got.message(nonce)
	return err == nil && ed25519.Verify(authority.Key[:], msg, sig)
}

// customerProofMatches establishes database consistency only. A backup
// taken before a withdrawal can still match the old receipt.
func (s *Store) customerProofMatches(ctx context.Context, a customerPreviewAssignment, b customerReservation, receipt [32]byte, project, origin string, generation int64) bool {
	if ctx.Err() != nil || receipt == [32]byte{} || a.Installation == [32]byte{} ||
		!commandID.MatchString(project) || !commandID.MatchString(b.BindingID) ||
		generation <= 0 || generation != b.Generation || generation > 1<<53-1 {
		return false
	}
	registration, err := previeworigin.CustomerRegistration(a.Dashboard, a.Shared, origin)
	if err != nil || !a.matches(a.Installation, a.Dashboard, a.Shared, project, origin, registration, generation) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return false
	}
	defer tx.Rollback()

	// Never queue a handshake behind a writer. Read under a fresh statement
	// snapshot after the shared lock succeeds, as in the withdrawal path.
	var locked bool
	if err = tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0))", "preview-project:"+project).Scan(&locked); err != nil || !locked {
		return false
	}
	verified, expires, err := customerProofWindow(ctx, tx, a, b, receipt, project)
	if err != nil || expires > a.Expires.Unix() {
		return false
	}

	// Charge the final query and transaction round trip to the remaining
	// window. A delayed response must not make an expired receipt usable.
	start := time.Now()
	var checked time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&checked); err != nil ||
		checked.Unix() < verified || checked.Unix() >= expires || tx.Commit() != nil {
		return false
	}
	return ctx.Err() == nil && time.Since(start) < time.Unix(expires, 0).Sub(checked)
}

// Caller holds the preview project lock. Only use after validating the
// assignment, receipt and reservation against the requested project.
func customerProofWindow(ctx context.Context, tx *sql.Tx, a customerPreviewAssignment, b customerReservation, receipt [32]byte, project string) (int64, int64, error) {
	commitment := a.commitment(b.BindingID)
	var verified, expires int64
	err := tx.QueryRowContext(ctx, `SELECT p.verified_at,p.expires_at
 FROM preview_customer_reservations r JOIN preview_customer_proofs p USING(binding_id)
 WHERE r.project_id=$1 AND r.installation=$2 AND r.binding_id=$3 AND r.generation=$4
 AND r.origin=$5 AND r.registration=$6 AND r.assignment_hash=$7 AND p.receipt_digest=$8
 AND r.generation=(SELECT max(generation) FROM preview_customer_reservations WHERE project_id=$1)
 AND NOT EXISTS (SELECT FROM preview_customer_withdrawals WHERE binding_id=r.binding_id)`,
		project, a.Installation[:], b.BindingID, b.Generation, a.Origin, a.Registration, commitment[:], receipt[:]).Scan(&verified, &expires)
	return verified, expires, err
}

// PublicationCurrent revalidates the loaded binding even with no traffic.
// A successful sample never authorizes a later handshake or request.
func (c *CustomerPreview) PublicationCurrent(ctx context.Context) bool {
	if c == nil || c.store == nil || c.store.db == nil {
		return false
	}
	a, b := c.proof.assignment, c.proof.reservation
	return c.store.customerProofCurrent(ctx, c.authority, a, b, c.proof.receipt, a.Project, a.Origin, b.Generation)
}
