//go:build integration

package enrollment

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRollbackHeartbeatConfirmation(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	replica := NewStore(db, s.issuer)
	cert := leaf(t, identity)
	now := time.Now().UTC()
	r := upgradegrant.RollbackHeartbeatRegistration{
		Node: identity.NodeID, Certificate: sha256.Sum256(cert.Raw), Expires: cert.NotAfter,
		Sequence: 7, Generation: strings.Repeat("a", 64), SourceGeneration: strings.Repeat("b", 64),
		Binding: upgradegrant.ReplayBinding{
			FromReceiptSHA256: strings.Repeat("c", 64), PlanSHA256: strings.Repeat("d", 64),
			AuthorizationSHA256: strings.Repeat("e", 64),
		},
		IssuerHeadSHA256: strings.Repeat("f", 64), RollbackIntentSHA256: strings.Repeat("1", 64),
		Intent: now.Add(-time.Minute), RollbackIntent: now.Add(-time.Second),
	}
	id := strings.Repeat("2", 32)
	caps := `{"host_generation_sha256":"` + r.Generation + `","service_invocation_id":"` + id + `"}`
	post := func(t *testing.T, seq int64, raw string) Node {
		t.Helper()
		n, err := replica.Heartbeat(ctx, cert, seq, []byte(raw))
		if err != nil {
			t.Fatal("ordinary heartbeat failed", err)
		}
		return n
	}
	post(t, 1, `{"host_generation_sha256":"`+r.SourceGeneration+`"}`)

	// A second connection can lock the node at administrator authorization
	// time. The same row must already be locked during issuer review.
	checkLock := func(t *testing.T, ctx context.Context, locked bool) {
		t.Helper()
		var node string
		err := db.QueryRowContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED", r.Node).Scan(&node)
		if locked && !errors.Is(err, sql.ErrNoRows) || !locked && (err != nil || node != r.Node) {
			t.Fatalf("expected locked=%v during registration, got %v", locked, err)
		}
	}
	allow := func(context.Context, *sql.Tx) error { return nil }
	deny := func(context.Context, *sql.Tx) error { return ErrUnauthorized }
	if wait, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, deny, func(context.Context, *sql.Tx) error {
		t.Fatal("issuer reviewed after administrator refusal")
		return nil
	}); !errors.Is(err, ErrUnauthorized) || wait != nil {
		t.Fatal("administrator refusal ignored", err)
	}
	if wait, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, allow, deny); !errors.Is(err, ErrUnauthorized) || wait != nil {
		t.Fatal("issuer refusal ignored", err)
	}
	if w, err := s.PrepareRollbackHeartbeat(ctx, r, nil, allow, allow); err == nil || w != nil {
		t.Fatal("missing audit callback accepted")
	}
	if wait, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, nil, allow); err == nil || wait != nil {
		t.Fatal("missing administrator authorization")
	}
	if wait, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, allow, nil); err == nil || wait != nil {
		t.Fatal("missing issuer review")
	}
	prepare := func(t *testing.T) func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		t.Helper()
		var authTx *sql.Tx
		reviewed := false
		wait, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, func(ctx context.Context, tx *sql.Tx) error {
			checkLock(t, ctx, authTx == tx)
			authTx = tx
			return nil
		}, func(ctx context.Context, tx *sql.Tx) error {
			checkLock(t, ctx, true)
			if authTx == nil || authTx != tx {
				t.Fatal("review outside authorization transaction")
			}
			reviewed = true
			return nil
		})
		if err != nil || wait == nil || !reviewed {
			t.Fatal("rollback registration failed", err)
		}
		return wait
	}
	forward := upgradegrant.HeartbeatAttempt{
		Node: r.Node, Certificate: r.Certificate, Expires: r.Expires, Sequence: r.Sequence,
		Generation: r.Generation, Pending: upgradegrant.Pending{Authorization: r.Binding.AuthorizationSHA256, Plan: r.Binding.PlanSHA256},
	}
	wait := prepare(t)
	if w, err := s.PrepareUpgradeHeartbeat(ctx, forward, testHeartbeatCommit, allow, allow); !errors.Is(err, ErrConflict) || w != nil {
		t.Fatal("forward registration replaced rollback", err)
	}
	if w, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, allow, allow); !errors.Is(err, ErrConflict) || w != nil {
		t.Fatal("duplicate rollback registration", err)
	}
	n := post(t, r.Sequence, caps)
	got, err := wait(ctx, id)
	if err != nil || !got.Matches(r, id) || n.LastHeartbeat == nil || !got.AcceptedAt.Equal(*n.LastHeartbeat) || n.State != "Validating" {
		t.Fatal("missing confirmation for committed ordinary heartbeat", err)
	}
	if got, err := wait(ctx, id); err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
		t.Fatal("confirmation used twice")
	}

	r.Sequence += 3
	forward.Sequence = r.Sequence
	fw, err := s.PrepareUpgradeHeartbeat(ctx, forward, testHeartbeatCommit, allow, allow)
	if err != nil {
		t.Fatal(err)
	}
	if w, err := s.PrepareRollbackHeartbeat(ctx, r, testHeartbeatCommit, allow, allow); !errors.Is(err, ErrConflict) || w != nil {
		t.Fatal("rollback replaced forward registration", err)
	}
	post(t, r.Sequence, caps)
	if _, err := fw(ctx); !errors.Is(err, ErrConflict) {
		t.Fatal("ordinary heartbeat satisfied forward registration", err)
	}

	for _, name := range []string{"wrong generation", "missing invocation", "null marker", "pending", "intervening", "second post", "wrong invocation"} {
		t.Run(name, func(t *testing.T) {
			r.Sequence += 3
			wait := prepare(t)
			observed := id
			switch name {
			case "wrong generation":
				post(t, r.Sequence, strings.Replace(caps, r.Generation, r.SourceGeneration, 1))
			case "missing invocation":
				post(t, r.Sequence, `{"host_generation_sha256":"`+r.Generation+`"}`)
			case "null marker":
				post(t, r.Sequence, `{"service_upgrade":null,`+caps[1:])
			case "pending":
				post(t, r.Sequence, `{"service_upgrade":{"authorization_sha256":"`+r.Binding.AuthorizationSHA256+`","plan_sha256":"`+r.Binding.PlanSHA256+`"},`+caps[1:])
			case "intervening":
				post(t, r.Sequence-1, caps)
				post(t, r.Sequence, caps)
			case "second post":
				post(t, r.Sequence, caps)
				post(t, r.Sequence+1, caps)
			case "wrong invocation":
				post(t, r.Sequence, caps)
				observed = strings.Repeat("3", 32)
			}
			if got, err := wait(ctx, observed); !errors.Is(err, ErrConflict) || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatal("expected invalidated confirmation", err)
			}
			// A well-formed but unmatched commitment cannot be consumed or
			// overwritten until a later heartbeat clears it or it expires.
			if name == "wrong generation" || name == "wrong invocation" {
				next := r
				next.Sequence += 2
				if w, err := s.PrepareRollbackHeartbeat(ctx, next, testHeartbeatCommit, allow, allow); w != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("replaced unmatched commitment", err)
				}
				post(t, r.Sequence+1, caps)
			}
		})
	}
}
