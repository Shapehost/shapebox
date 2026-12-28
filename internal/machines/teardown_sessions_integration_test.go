//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

type teardownSessionFixture struct {
	round      *teardownApprovalRound
	requests   [2]context.Context
	principals [2]auth.Principal
}

// Seed only the session rows. Login audit events would move the already
// reviewed chain head. Authenticate the two bearer tokens independently.
func newTeardownSessionFixture(t *testing.T, ctx context.Context, s *Store, pins teardownExportPins, review teardownAssignmentReview) teardownSessionFixture {
	t.Helper()
	statement, err := pins.statement(review)
	if err != nil {
		t.Fatal(err)
	}
	round, err := newTeardownApprovalRound(pins, statement)
	if err != nil {
		t.Fatal(err)
	}
	f := authenticatedTeardownAdmins(t, ctx, s, pins)
	f.round = round
	return f
}

func authenticatedTeardownAdmins(t *testing.T, ctx context.Context, s *Store, pins teardownExportPins) teardownSessionFixture {
	t.Helper()
	var f teardownSessionFixture
	svc := auth.NewService(s.db)
	for i, actor := range []string{pins.Scope.Actor, pins.SecondAdmin} {
		session, err := id()
		if err != nil {
			t.Fatal(err)
		}
		var secret [32]byte
		rand.Read(secret[:])
		digest := sha256.Sum256(append([]byte("agents-cloud/session/v1\x00"), secret[:]...))
		if _, err := s.db.ExecContext(ctx, `INSERT INTO auth_sessions(id,user_id,token_hash,expires_at)
 VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, session, actor, digest[:]); err != nil {
			t.Fatal(err)
		}
		principal, err := svc.Authenticate(ctx, base64.RawURLEncoding.EncodeToString(secret[:]))
		if err != nil || principal.User.ID != actor || !principal.User.PlatformAdmin || principal.SessionID != session {
			t.Fatal("administrator session authentication failed", err)
		}
		f.principals[i] = principal
		f.requests[i] = audit.WithRequest(ctx, audit.Request{UserID: principal.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: principal.SessionID})
	}
	return f
}

func (f teardownSessionFixture) approve(t *testing.T, pair [2][]byte) context.Context {
	t.Helper()
	for i, sig := range pair {
		if err := f.round.submit(f.requests[i], f.principals[i], sig); err != nil {
			t.Fatal("administrator submission", i, err)
		}
	}
	ctx, err := f.round.context(f.requests[0])
	if err != nil || ctx == nil {
		t.Fatal("approval context", err)
	}
	return ctx
}

func approvedTeardownSession(t *testing.T, ctx context.Context, s *Store, pins teardownExportPins, review teardownAssignmentReview, pair [2][]byte) (context.Context, string) {
	t.Helper()
	f := newTeardownSessionFixture(t, ctx, s, pins, review)
	return f.approve(t, pair), f.principals[0].SessionID
}

func TestTeardownApprovalSessions(t *testing.T) {
	checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
		_, head := fixtureAssignment(scope, ordinary)
		var tip []byte
		if err := s.db.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&head.Anchor.Seq, &tip); err != nil {
			t.Fatal(err)
		}
		head.Anchor.Hash = [32]byte(tip)
		pins, sign := testExportApprovals(t, s.db, scope, head.Anchor)
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		issue := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
		candidate, err := s.reviewTeardownInventory(ctx, source, issue, time.Now, &head)
		if err != nil {
			t.Fatal(err)
		}
		review := teardownAssignmentReview{*candidate, head}
		statement, err := pins.statement(review)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := sign(ctx, statement)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"no_signatures", "requester_only", "swapped_signatures", "revoked_second", "expired_second", "stale_authentication", "future_requester", "future_second", "fresh_pair"} {
			t.Run(name, func(t *testing.T) {
				f := newTeardownSessionFixture(t, ctx, s, pins, review)
				request := f.requests[0]
				switch name {
				case "no_signatures", "requester_only", "swapped_signatures":
					if name == "requester_only" {
						if err := f.round.submit(request, f.principals[0], pair[0]); err != nil {
							t.Fatal(err)
						}
					}
					if name == "swapped_signatures" {
						for i, principal := range f.principals {
							if err := f.round.submit(f.requests[i], principal, pair[1-i]); !errors.Is(err, ErrUnauthorized) {
								t.Fatal("accepted other administrator's signature", i, err)
							}
						}
					}
					if _, err := f.round.context(request); err == nil {
						t.Fatal("issued a context before both approvals")
					}
				case "future_requester", "future_second":
					i := 0
					if name == "future_second" {
						i = 1
						f.requests[i] = WithTeardownApprovalAge(f.requests[i], time.Minute)
					}
					request = f.approve(t, pair)
					if _, err := s.db.ExecContext(ctx, "UPDATE auth_sessions SET created_at=clock_timestamp()+interval '2 minutes' WHERE id=$1", f.principals[i].SessionID); err != nil {
						t.Fatal(err)
					}
				case "stale_authentication":
					f.requests[1] = WithTeardownApprovalAge(f.requests[1], time.Minute)
					request = f.approve(t, pair)
					if _, err := s.db.ExecContext(ctx, "UPDATE auth_sessions SET created_at=clock_timestamp()-interval '2 minutes' WHERE id=$1", f.principals[1].SessionID); err != nil {
						t.Fatal(err)
					}
				case "revoked_second", "expired_second":
					request = f.approve(t, pair)
					query := "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1"
					if name == "expired_second" {
						query = "UPDATE auth_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1"
					}
					if _, err := s.db.ExecContext(ctx, query, f.principals[1].SessionID); err != nil {
						t.Fatal(err)
					}
				case "fresh_pair":
					request = f.approve(t, pair)
					if _, err := f.round.context(f.requests[0]); err == nil {
						t.Fatal("sealed one approval round twice")
					}
				}
				out, window, err := s.releaseTeardownExportWindow(request, pins, review, pair)
				if name == "fresh_pair" {
					if err != nil || out == nil || !bytes.Equal(out.Body, candidate.Body) || !bytes.Equal(out.Signature, candidate.Signature) {
						t.Fatal("fresh approvals failed to release original inventory", err)
					}
					var committed bool
					err = s.db.QueryRowContext(ctx, `SELECT count(*)=1 FROM audit_events e JOIN audit_chain_head h
 ON h.seq=e.seq AND h.row_hash=e.row_hash WHERE e.action='node.inventory.export' AND e.seq=$1
 AND e.prev_hash=$2 AND e.actor_id=$3 AND e.auth_session_id=$4 AND e.details->>'second_admin_id'=$5`,
						head.Anchor.Seq+1, tip, scope.Actor, f.principals[0].SessionID, pins.SecondAdmin).Scan(&committed)
					if err != nil || !committed {
						t.Fatal("fresh approvals did not commit the attributed successor", err)
					}
					return
				}
				if out != nil || window != (teardownReleaseWindow{}) || !errors.Is(err, ErrUnauthorized) {
					t.Fatal("expected refusal before disclosure", err)
				}
				var clean bool
				err = s.db.QueryRowContext(ctx, `SELECT seq=$1 AND row_hash=$2 AND NOT EXISTS
 (SELECT 1 FROM audit_events WHERE action='node.inventory.export') FROM audit_chain_head`, head.Anchor.Seq, tip).Scan(&clean)
				if err != nil || !clean {
					t.Fatal("refusal changed the reviewed audit head", err)
				}
			})
		}
	})
}

func TestTeardownSessionHandoff(t *testing.T) {
	for _, history := range []string{"ordinary assignment", "authorized"} {
		t.Run(history, func(t *testing.T) {
			f, _, pool := assignmentReaderFixture(t)
			prior := machinesDatabase
			machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
			defer func() { machinesDatabase = prior }()
			checkMixedSnapshotOwners(t, history, func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, _ Command) {
				authority, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
				p, approve := testExportApprovals(t, f.Owner, scope, tip)
				admins := authenticatedTeardownAdmins(t, ctx, s, p)
				source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
				sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
				var expected [2]string
				calls := 0
				collect := TeardownSessionCollector(func(request context.Context, statement []byte, submit func(context.Context, auth.Principal, []byte) error) error {
					calls++
					sum := sha256.Sum256(statement)
					if expected[0] != hex.EncodeToString(sum[:]) || expected[1] != expected[0] {
						t.Fatal("collector received an unreviewed statement")
					}
					if pool.Stats().InUse != 0 || f.Owner.Stats().InUse != 0 {
						t.Fatal("database connection held during review")
					}
					pair, err := approve(request, statement)
					if err != nil {
						return err
					}
					statement[0] ^= 1
					for _, i := range []int{1, 0} {
						if submit(admins.requests[1-i], admins.principals[i], pair[i]) == nil {
							t.Fatal("accepted conflicting request")
						}
						if err := submit(admins.requests[i], admins.principals[i], pair[i]); err != nil {
							return err
						}
						if submit(admins.requests[i], admins.principals[i], pair[i]) == nil {
							t.Fatal("duplicate signature accepted")
						}
						pair[i][0] ^= 1
					}
					return nil
				})
				request := WithTeardownSessionCollector(admins.requests[0], collect)
				if hasTeardownApprover(request, p, approve) || hasTeardownApprover(admins.requests[0], p, approve) {
					t.Fatal("request accepted offline fallback")
				}
				reader := NewStore(pool)
				review := teardownApprovalReview{
					store: s, reader: reader, authority: authority, pins: p, source: source, paired: history == "authorized",
				}
				actors := [2]string{scope.Actor, p.SecondAdmin}
				for i := range actors {
					review.deliver[i] = func(step context.Context, c teardownCommitment) (teardownCommitment, error) {
						if step.Err() != nil || expected[i] != "" || calls != 0 || c.Digest == "" ||
							i == 1 && expected[0] == "" || c.Actor != actors[i] || c.Key != p.Keys[i] || pool.Stats().InUse != 0 || f.Owner.Stats().InUse != 0 {
							t.Fatal("unexpected approval commitment", i)
						}
						expected[i] = c.Digest
						return c, nil
					}
				}
				issue := func(at time.Time) teardownAssignmentReview {
					t.Helper()
					clock := func() time.Time { return at }
					if review.paired {
						inv, err := s.reviewTeardownJournal(request, source, sign, clock)
						if err != nil {
							t.Fatal(err)
						}
						return teardownAssignmentReview{inventory: *inv}
					}
					candidate, err := s.reviewTeardownWithAssignments(request, reader, authority, source, sign, clock)
					if err != nil {
						t.Fatal(err)
					}
					return *candidate
				}
				candidate := issue(time.Now())
				statement, err := p.statement(candidate)
				if err != nil {
					t.Fatal(err)
				}
				refuse := func(reason string, r teardownApprovalReview, inv teardownSignedReview) {
					t.Helper()
					if digest, err := r.verify(request, inv); !errors.Is(err, ErrConflict) || digest != "" {
						t.Fatal("accepted invalid review", reason, err)
					}
				}
				stale := review
				stale.pins.Tip.Hash[0] ^= 1
				refuse("stale audit tip", stale, candidate.inventory)
				bad := candidate.inventory
				bad.Signature = bytes.Clone(bad.Signature)
				bad.Signature[0] ^= 1
				refuse("signature", review, bad)
				refuse("expired", review, issue(time.Now().Add(-time.Hour)).inventory)
				refuse("future", review, issue(time.Now().Add(time.Hour)).inventory)
				block := func(reason string, step context.Context, offer []byte) {
					t.Helper()
					_, pair, err := collectTeardownApprovals(step, p, offer, candidate.inventory, nil)
					if err == nil || pair[0] != nil || pair[1] != nil || calls != 0 || expected != [2]string{} {
						t.Fatal("approval escaped refusal", reason)
					}
				}
				block("missing review", request, statement)
				block("stale tip", withTeardownApprovalReview(request, stale), statement)
				other := candidate
				other.inventory = bad
				changed, err := p.statement(other)
				if err != nil {
					t.Fatal(err)
				}
				block("changed statement", withTeardownApprovalReview(request, review), changed)
				ack := func(_ context.Context, c teardownCommitment) (teardownCommitment, error) { return c, nil }
				plain := review
				plain.deliver = [2]teardownDelivery{ack, ack}
				for i := range actors {
					missing := review
					missing.deliver[i] = nil
					block("missing delivery", withTeardownApprovalReview(request, missing), statement)
					for _, reason := range []string{"failed", "duplicate actor", "duplicate key", "duplicate recipient", "wrong digest", "canceled"} {
						step, cancel := context.WithCancel(request)
						failed := plain
						var attempts [2]int
						failed.deliver[1-i] = func(_ context.Context, c teardownCommitment) (teardownCommitment, error) {
							attempts[1-i]++
							return c, nil
						}
						failed.deliver[i] = func(_ context.Context, c teardownCommitment) (teardownCommitment, error) {
							attempts[i]++
							switch reason {
							case "failed":
								return c, ErrConflict
							case "duplicate actor":
								c.Actor = actors[1-i]
							case "duplicate key":
								c.Key = p.Keys[1-i]
							case "duplicate recipient":
								c.Actor, c.Key = actors[1-i], p.Keys[1-i]
							case "wrong digest":
								c.Digest = hex.EncodeToString(p.Keys[i][:])
							case "canceled":
								cancel()
							}
							return c, nil
						}
						block(reason, withTeardownApprovalReview(step, failed), statement)
						cancel()
						if attempts != [2]int{1, i} {
							t.Fatal("expected one commitment attempt", reason, i)
						}
					}
				}
				swapped := plain
				for i := range actors {
					swapped.deliver[i] = func(_ context.Context, c teardownCommitment) (teardownCommitment, error) {
						c.Actor, c.Key = actors[1-i], p.Keys[1-i]
						return c, nil
					}
				}
				block("swapped recipients", withTeardownApprovalReview(request, swapped), statement)
				drift := plain
				changedScope := false
				drift.source = func(context.Context) (teardownReviewScope, error) {
					if changedScope {
						return teardownReviewScope{}, ErrConflict
					}
					return scope, nil
				}
				drift.deliver[0] = func(_ context.Context, c teardownCommitment) (teardownCommitment, error) {
					changedScope = true
					return c, nil
				}
				drift.deliver[1] = review.deliver[1]
				block("scope changed during commitment", withTeardownApprovalReview(request, drift), statement)
				if !changedScope {
					t.Fatal("commitment callback not reached")
				}
				changedScope = false
				drift.deliver = [2]teardownDelivery{ack, drift.deliver[0]}
				block("scope changed during second delivery", withTeardownApprovalReview(request, drift), statement)
				if !changedScope {
					t.Fatal("second delivery not reached")
				}
				var late func() error
				abandon := WithTeardownSessionCollector(request, func(step context.Context, body []byte, submit func(context.Context, auth.Principal, []byte) error) error {
					pair, err := approve(step, body)
					if err != nil {
						t.Fatal(err)
					}
					late = func() error { return submit(admins.requests[0], admins.principals[0], pair[0]) }
					return ErrConflict
				})
				block("aborted collector", withTeardownApprovalReview(abandon, plain), statement)
				if late == nil || late() == nil {
					t.Fatal("abandoned round accepted a new approval")
				}
				changedScope = false
				drift.deliver = plain.deliver
				moved := WithTeardownSessionCollector(request, func(step context.Context, body []byte, submit func(context.Context, auth.Principal, []byte) error) error {
					pair, err := approve(step, body)
					if err != nil {
						t.Fatal(err)
					}
					for i := range pair {
						if err := submit(admins.requests[i], admins.principals[i], pair[i]); err != nil {
							t.Fatal(err)
						}
					}
					changedScope = true
					return nil
				})
				block("independent scope changed after signatures", withTeardownApprovalReview(moved, drift), statement)
				if !changedScope {
					t.Fatal("missing paired submissions before independent drift")
				}
				// Neither the five-minute inventory nor the ordinary reader's
				// 30-second budget may extend the administrators' approval.
				// Observe the exact bound at the successor without sleeping.
				var limit time.Time
				if review.paired {
					err := s.db.QueryRowContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '2 minutes'
 WHERE id=$1 RETURNING expires_at`, admins.principals[1].SessionID).Scan(&limit)
					if err != nil {
						t.Fatal(err)
					}
					admins.principals[1].ExpiresAt = limit
				} else {
					var created time.Time
					if err := s.db.QueryRowContext(ctx, "SELECT created_at FROM auth_sessions WHERE id=$1", admins.principals[0].SessionID).Scan(&created); err != nil {
						t.Fatal(err)
					}
					limit = time.Now().Add(25 * time.Second).Round(0)
					admins.requests[0] = WithTeardownApprovalAge(admins.requests[0], limit.Sub(created))
				}
				fetch := authority.Fetch
				successorSeen := false
				authority.Fetch = func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
					head, sig, err := fetch(step, node, nonce)
					if err == nil && head.Seq == tip.Seq+1 {
						successorSeen = true
						if deadline, ok := step.Deadline(); !ok || !deadline.Equal(limit) {
							t.Fatalf("successor deadline %v, want %v", deadline, limit)
						}
					}
					return head, sig, err
				}
				request = withTeardownApprovalReview(request, review)
				if history == "authorized" {
					signed, err := s.reviewTeardownJournal(request, source, sign, time.Now)
					if err != nil {
						t.Fatal(err)
					}
					out, state, err := s.releaseTeardownPairsWithRefresh(request, reader, authority, p, source, *signed, nil)
					if err != nil || out == nil || state == nil {
						t.Fatal("session paired handoff", err)
					}
				} else {
					out, err := s.reviewAndReleaseTeardownAssignments(request, reader, authority, p, source, sign, nil)
					if err != nil || out == nil {
						t.Fatal("session assignment handoff", err)
					}
				}
				if !successorSeen {
					t.Fatal("handoff skipped the committed successor")
				}
				if calls != 1 {
					t.Fatal("unexpected administrator review count", calls)
				}
			})
		})
	}
}
