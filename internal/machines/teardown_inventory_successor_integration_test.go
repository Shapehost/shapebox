//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestTeardownExportSuccessor(t *testing.T) {
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
		set, _ := fixtureAssignment(scope, ordinary)
		initial, pin, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		candidate, err := s.reviewTeardownWithAssignments(ctx, NewStore(pool), initial, source, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, time.Now)
		if err != nil || candidate == nil || candidate.head.Anchor != pin || candidate.head.AssignmentsSHA256 != set.SHA256() {
			t.Fatal("pre-commit review", err)
		}
		exec := func(q string) {
			t.Helper()
			if _, err := f.Owner.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		exec("INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('second','second@example.test','unused',true)")
		review := *candidate
		p := teardownExportPins{Scope: scope, SecondAdmin: "second", Tip: pin}
		var keys [2]ed25519.PrivateKey
		for i := range keys {
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			p.Keys[i], keys[i] = [32]byte(pub), priv
		}
		full := p
		full.Tip.Seq = audit.MaxAssignmentRows
		limit := review
		limit.head.Anchor = full.Tip
		if _, err := full.statement(limit); err == nil {
			t.Fatal("no room for disclosure event")
		}
		sign := func(p teardownExportPins) [2][]byte {
			t.Helper()
			body, err := p.statement(review)
			if err != nil {
				t.Fatal(err)
			}
			return [2][]byte{ed25519.Sign(keys[0], body), ed25519.Sign(keys[1], body)}
		}
		approvals := sign(p)
		reader := NewStore(pool)

		pub, witness, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		tip := p.Tip
		nonces := map[[32]byte]bool{}
		var during func()
		authority := teardownAssignmentAuthority{Retained: p.Tip, Witness: pub, Fetch: func(_ context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			if node != scope.NodeID || nonce == [32]byte{} || nonces[nonce] || pool.Stats().InUse != 0 {
				t.Fatal("unexpected witness challenge")
			}
			nonces[nonce] = true
			if during != nil {
				during()
				during = nil
			}
			b, err := json.Marshal(tip)
			msg := append([]byte(assignmentHeadDomain), nonce[:]...)
			return tip, ed25519.Sign(witness, append(msg, b...)), err
		}}
		refuse := func(name string, p teardownExportPins, a [2][]byte) {
			t.Helper()
			if got, err := reader.reviewTeardownExportSuccessor(ctx, authority, p, review, a, source); err == nil || got != (verifiedAssignmentHead{}) {
				t.Fatal(name, got, err)
			}
		}
		refuse("uncommitted", p, approvals)
		if out, err := s.releaseTeardownExport(ctx, p, review, approvals); err != nil || out == nil {
			t.Fatal(err)
		}
		refuse("stale witness", p, approvals)
		// Only the test witness uses the SQL head to simulate independent publication.
		readTip := func() {
			var hash []byte
			if err := f.Owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&tip.Seq, &hash); err != nil {
				t.Fatal(err)
			}
			tip.Hash = [32]byte(hash)
		}
		readTip()
		tip.Hash[0] ^= 1
		refuse("wrong witness hash", p, approvals)
		tip.Hash[0] ^= 1
		refuse("one signature", p, [2][]byte{approvals[0], nil})
		changed := p
		changed.SecondAdmin = "admin2"
		exec("INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin2','admin2@example.test','unused',true)")
		refuse("different authorized event", changed, sign(changed))
		during = func() { exec("UPDATE auth_users SET platform_admin=false WHERE id='second'") }
		refuse("second administrator withdrawn", p, approvals)
		if during != nil {
			t.Fatal("did not reach witness")
		}
		exec("UPDATE auth_users SET platform_admin=true WHERE id='second'")
		n := len(nonces)
		got, err := reader.reviewTeardownExportSuccessor(ctx, authority, p, review, approvals, source)
		if err != nil || got.Anchor != tip || got.AssignmentsSHA256 != set.SHA256() || len(nonces) != n+2 {
			t.Fatal("refresh", got, err)
		}
		if out, err := s.releaseTeardownExport(ctx, p, review, approvals); err == nil || out != nil {
			t.Fatal("released twice")
		}
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := audit.RecordAndCommit(ctx, tx, audit.Admin("admin", "node.revoke", audit.OutcomeSucceeded).Target("", "other").With("previous_state", "Validating")); err != nil {
			t.Fatal(err)
		}
		readTip()
		refuse("unrelated append", p, approvals)
	})
}
