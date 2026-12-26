package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// Only authenticated request handlers may supply principals. Never retain
// cookies or a requester's credentials for use in the other approval.
type teardownApprovalRound struct {
	mu        sync.Mutex
	pins      teardownExportPins
	statement []byte
	approvals teardownSessionApprovals
	sealed    bool
	current   func() bool
}

type teardownSessionApprovals struct {
	digest     [32]byte
	sessions   [2]string
	expires    [2]time.Time
	maxAge     [2]time.Duration
	signatures [2][ed25519.SignatureSize]byte
}
type teardownSessionsKey struct{}

func newTeardownApprovalRound(p teardownExportPins, statement []byte) (*teardownApprovalRound, error) {
	if !p.valid() || len(statement) > 64<<10 || !bytes.HasPrefix(statement, []byte(teardownExportDomain)) {
		return nil, ErrUnauthorized
	}
	return &teardownApprovalRound{pins: p, statement: bytes.Clone(statement)}, nil
}

func (r *teardownApprovalRound) submit(ctx context.Context, principal auth.Principal, sig []byte) error {
	if r == nil || ctx == nil || assignmentReviewExpired(ctx) || !principal.User.PlatformAdmin || len(sig) != ed25519.SignatureSize {
		return ErrUnauthorized
	}
	request, ok := audit.RequestFrom(ctx)
	if !ok || !teardownRequesterMatches(ctx, principal.User.ID) || request.AuthSessionID != principal.SessionID {
		return ErrUnauthorized
	}
	i := 0
	if principal.User.ID == r.pins.SecondAdmin {
		i = 1
	} else if principal.User.ID != r.pins.Scope.Actor {
		return ErrUnauthorized
	}
	signature := [ed25519.SignatureSize]byte(sig)
	r.mu.Lock()
	defer r.mu.Unlock()
	a := &r.approvals
	if r.sealed || r.current != nil && !r.current() || a.sessions[i] != "" || a.sessions[1-i] == principal.SessionID ||
		!ed25519.Verify(r.pins.Keys[i][:], r.statement, signature[:]) || !time.Now().Before(principal.ExpiresAt) || assignmentReviewExpired(ctx) {
		return ErrUnauthorized
	}
	age, _ := ctx.Value(teardownAgeKey{}).(time.Duration)
	if age < 0 {
		return ErrUnauthorized
	}
	a.maxAge[i] = age
	a.sessions[i], a.expires[i], a.signatures[i] = principal.SessionID, principal.ExpiresAt, signature
	return nil
}

// Seal a value snapshot under the original requester's attribution. Only
// the conditional audit append consumes the pair across process restarts.
func (r *teardownApprovalRound) context(ctx context.Context) (context.Context, error) {
	if r == nil || ctx == nil {
		return nil, ErrUnauthorized
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	req, ok := audit.RequestFrom(ctx)
	a := r.approvals
	if !ok || r.sealed || r.current != nil && !r.current() || !teardownRequesterMatches(ctx, r.pins.Scope.Actor) || req.AuthSessionID != a.sessions[0] ||
		!time.Now().Before(a.expires[0]) || !time.Now().Before(a.expires[1]) || assignmentReviewExpired(ctx) {
		return nil, ErrUnauthorized
	}
	r.sealed = true
	a.digest = sha256.Sum256(r.statement)
	return context.WithValue(ctx, teardownSessionsKey{}, a), nil
}

// An authenticated export has no fallback to the offline signing callback.
// The caller supplies separate authenticated requests, without holding a
// database connection while the administrators review the statement.
type TeardownSessionCollector func(context.Context, []byte, func(context.Context, auth.Principal, []byte) error) error
type teardownCollectorKey struct{}

// WithTeardownSessionCollector binds the trusted issuer's collection channel
// to the original requester. HTTP requests cannot install their own collector.
func WithTeardownSessionCollector(ctx context.Context, collect TeardownSessionCollector) context.Context {
	return context.WithValue(ctx, teardownCollectorKey{}, collect)
}

type teardownAgeKey struct{}

// WithTeardownApprovalAge carries the server's authentication age policy
// through the short submission request to the final audit transaction.
func WithTeardownApprovalAge(ctx context.Context, age time.Duration) context.Context {
	return context.WithValue(ctx, teardownAgeKey{}, age)
}

func hasTeardownApprover(ctx context.Context, p teardownExportPins, offline teardownExportApprover) bool {
	_, online := audit.RequestFrom(ctx)
	collector, _ := ctx.Value(teardownCollectorKey{}).(TeardownSessionCollector)
	if online {
		r, ok := ctx.Value(teardownApprovalReviewKey{}).(teardownApprovalReview)
		return ok && r.pins == p && r.deliver[0] != nil && r.deliver[1] != nil && collector != nil && offline == nil && teardownRequesterMatches(ctx, p.Scope.Actor)
	}
	return collector == nil && offline != nil
}

func collectTeardownApprovals(ctx context.Context, p teardownExportPins, statement []byte, inv teardownSignedReview, offline teardownExportApprover) (context.Context, [2][]byte, error) {
	var zero [2][]byte
	if !hasTeardownApprover(ctx, p, offline) {
		return ctx, zero, ErrUnauthorized
	}
	if offline != nil {
		pair, err := offline(ctx, statement)
		return ctx, pair, err
	}
	collector := ctx.Value(teardownCollectorKey{}).(TeardownSessionCollector)
	review := ctx.Value(teardownApprovalReviewKey{}).(teardownApprovalReview)
	round, err := newTeardownApprovalRound(p, statement)
	var window approvalWindow
	if err != nil || len(inv.Body) > 4<<20 || json.Unmarshal(inv.Body, &window) != nil || !window.live(ctx) {
		return ctx, zero, ErrUnauthorized
	}
	step, cancel := context.WithDeadline(ctx, time.Unix(window.ExpiresAt, 0))
	defer cancel()
	expected, err := review.verify(step, inv)
	actual := sha256.Sum256(round.statement)
	if err != nil || expected != hex.EncodeToString(actual[:]) || !window.live(step) {
		return ctx, zero, ErrUnauthorized
	}
	// No offer until both recipients have independently acknowledged the
	// same review. Recheck after each external call, including the first:
	// loss of authority during delivery must stop the second disclosure.
	for i, actor := range [2]string{p.Scope.Actor, p.SecondAdmin} {
		want := teardownCommitment{Actor: actor, Key: p.Keys[i], Digest: expected}
		if !window.live(step) {
			return ctx, zero, ErrUnauthorized
		}
		got, err := review.deliver[i](step, want)
		if err != nil || got != want || !window.live(step) {
			return ctx, zero, ErrUnauthorized
		}
		current, err := review.verify(step, inv)
		if err != nil || current != expected || !window.live(step) {
			return ctx, zero, ErrUnauthorized
		}
	}
	// A retained submit callback must expire with this collection even
	// if the caller later supplies a fresh authenticated request.
	round.current = func() bool { return window.live(step) }
	if collector(step, bytes.Clone(round.statement), round.submit) != nil || !window.live(step) {
		return ctx, zero, ErrUnauthorized
	}
	bound, err := round.context(ctx)
	if err != nil {
		return ctx, zero, err
	}
	// The issuer rechecks its own inputs before disclosure. Recheck the
	// independent reader too, after both signatures are sealed.
	current, err := review.verify(step, inv)
	if err != nil || current != expected || !window.live(step) {
		return ctx, zero, ErrUnauthorized
	}
	a := bound.Value(teardownSessionsKey{}).(teardownSessionApprovals)
	return bound, [2][]byte{a.signatures[0][:], a.signatures[1][:]}, nil
}

func (e *approvedTeardownExport) lockSessions(ctx context.Context, tx *sql.Tx, signatures [2][]byte) (time.Time, time.Time, error) {
	start, end := time.Unix(e.issued, 0), time.Unix(e.expires, 0)
	req, online := audit.RequestFrom(ctx)
	a, bound := ctx.Value(teardownSessionsKey{}).(teardownSessionApprovals)
	if !online && !bound {
		return start, end, nil
	}
	if !online || !bound || !teardownRequesterMatches(ctx, e.pins.Scope.Actor) || req.AuthSessionID != a.sessions[0] ||
		a.sessions[0] == a.sessions[1] || hex.EncodeToString(a.digest[:]) != e.approval {
		return time.Time{}, time.Time{}, ErrUnauthorized
	}
	if err := lockTeardownTables(ctx, tx, e.pins.Scope.Schema, []string{"auth_sessions"}); err != nil {
		return time.Time{}, time.Time{}, err
	}
	for i, user := range []string{e.pins.Scope.Actor, e.pins.SecondAdmin} {
		var created, expires time.Time
		if !bytes.Equal(signatures[i], a.signatures[i][:]) || !commandID.MatchString(a.sessions[i]) {
			return time.Time{}, time.Time{}, ErrUnauthorized
		}
		err := tx.QueryRowContext(ctx, `SELECT created_at,expires_at FROM auth_sessions WHERE id=$1 AND user_id=$2
 AND revoked_at IS NULL AND expires_at>pg_catalog.clock_timestamp() FOR SHARE`, a.sessions[i], user).Scan(&created, &expires)
		if err != nil || !expires.Equal(a.expires[i]) {
			return time.Time{}, time.Time{}, ErrUnauthorized
		}
		if created.After(start) {
			start = created
		}
		if age := a.maxAge[i]; age > 0 && created.Add(age).Before(end) {
			end = created.Add(age)
		}
		if expires.Before(end) {
			end = expires
		}
	}
	// Sample the database clock after both row locks. Carry the intersection
	// into the audit append so a later clock rollback cannot predate either login.
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&now); err != nil {
		return time.Time{}, time.Time{}, err
	}
	if now.Before(start) || !now.Before(end) || !time.Now().Before(end) {
		return time.Time{}, time.Time{}, ErrUnauthorized
	}
	return start, end, nil
}
