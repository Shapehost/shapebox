//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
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
		t.Run("retained export", func(t *testing.T) {
			tx, err := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			rows, err := audit.ReadAssignmentRows(ctx, tx, scope.Schema, pin.Seq, pin.Hash)
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			local := teardownproof.Installation{NodeID: scope.NodeID, PlanDigest: scope.InstallPlanSHA256,
				PlanFile: hex.EncodeToString(scope.Installation.PlanFile[:]), Intent: hex.EncodeToString(scope.Installation.Intent[:]),
				Complete: hex.EncodeToString(scope.Installation.Complete[:]), DataIdentity: scope.Installation.DataIdentity}
			// Only the fixture derives these local and enrollment observations
			// from the original pins. The successor came from the live review.
			enrollment := scope.Installation.Enrollment
			if !p.matchesRetainedExport(ctx, local, enrollment, got.Anchor, review, approvals, rows) {
				t.Fatal("original disclosure refused")
			}
			// The teardown plan and receipt hashes are synthetic. The two
			// approvals and disclosure event come from the release above.
			retained := retainedDisclosurePin{
				plan: strings.Repeat("a", 64), receipt: strings.Repeat("b", 64),
				export: p, successor: got.Anchor,
			}
			for _, name := range []string{"failed source", "canceled", "duplicate pins", "count", "negative index", "extra index", "plan hash", "receipt hash", "installation", "changed evidence"} {
				t.Run("reviewer "+name, func(t *testing.T) {
					c, cancel := context.WithCancel(ctx)
					defer cancel()
					reads := 0
					read := func(step context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
						reads++
						if step.Err() != nil || index != 0 {
							t.Fatal("unexpected disclosure read", index, step.Err())
						}
						if name == "failed source" {
							return review, approvals, enrollment, rows, ErrConflict
						}
						pair := approvals
						if reads == 2 {
							pair[1] = nil
						}
						return review, pair, enrollment, rows, nil
					}
					if name == "duplicate pins" {
						if fixtureDisclosureReviewer(t, []retainedDisclosurePin{retained, retained}, read) != nil || reads != 0 {
							t.Fatal("duplicate disclosure pins accepted or reached source")
						}
						return
					}
					check := fixtureDisclosureReviewer(t, []retainedDisclosurePin{retained}, read)
					if check == nil {
						t.Fatal("valid disclosure pins refused")
					}
					req := teardownproof.RetainedRequest{Index: 0, Count: 1, PlanSHA256: retained.plan, ReceiptSHA256: retained.receipt, Installation: local}
					wantReads := 0
					switch name {
					case "failed source":
						wantReads = 1
					case "canceled":
						cancel()
					case "count":
						req.Count++
					case "negative index":
						req.Index = -1
					case "extra index":
						req.Index = req.Count
					case "plan hash":
						req.PlanSHA256 = strings.Repeat("c", 64)
					case "receipt hash":
						req.ReceiptSHA256 = strings.Repeat("c", 64)
					case "installation":
						req.Installation.DataIdentity[0] ^= 1
					case "changed evidence":
						if !check(c, req) || reads != 1 {
							t.Fatal("original evidence refused or read count changed", reads)
						}
						wantReads = 2
					}
					if check(c, req) || reads != wantReads {
						t.Fatal("disclosure accepted or unexpected reads", reads, wantReads)
					}
				})
			}
			for _, name := range []string{"node", "plan", "file", "intent", "completion", "DATA", "enrollment", "first approval", "second approval", "body", "signature", "other pair", "successor", "earlier event", "disclosure", "short", "extra", "canceled"} {
				t.Run(name, func(t *testing.T) {
					c, cancel := context.WithCancel(ctx)
					defer cancel()
					input, observed, anchor, candidate, pair := local, enrollment, got.Anchor, review, approvals
					history := slices.Clone(rows)
					pins := p
					switch name {
					case "node":
						input.NodeID += "2"
					case "plan":
						input.PlanDigest = strings.Repeat("f", 64)
					case "file":
						input.PlanFile = strings.Repeat("f", 64)
					case "intent":
						input.Intent = strings.Repeat("f", 64)
					case "completion":
						input.Complete = strings.Repeat("f", 64)
					case "DATA":
						input.DataIdentity[0] ^= 1
					case "enrollment":
						observed[0] ^= 1
					case "first approval":
						pair[0] = pair[1]
					case "second approval":
						pair[1] = pair[0]
					case "body":
						candidate.inventory.Body = append(slices.Clone(candidate.inventory.Body), ' ')
					case "signature":
						candidate.inventory.Signature = slices.Clone(candidate.inventory.Signature)
						candidate.inventory.Signature[0] ^= 1
					case "other pair":
						pins = changed
						pair = sign(changed)
					case "successor":
						anchor.Hash[0] ^= 1
					case "earlier event":
						history[0].ActorID += "2"
					case "disclosure":
						history[len(history)-1].ActorID += "2"
					case "short":
						history = history[:len(history)-1]
					case "extra":
						history = append(history, history[len(history)-1])
					case "canceled":
						cancel()
					}
					if pins.matchesRetainedExport(c, input, observed, anchor, candidate, pair, history) {
						t.Fatal("mismatch accepted")
					}
				})
			}
		})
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
