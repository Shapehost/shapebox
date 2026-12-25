//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Use a real redeemed ticket, cold source and fork, and the single approved
// audit append. Only the locked local observation and witness are simulated.
func TestTeardownColdInstallationSource(t *testing.T) {
	f, _, pool := assignmentReaderFixture(t)
	node := newEnrolledTeardownNode(t, t.Context(), f.Owner, "")
	inspect := func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, _ Command) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		scope.Installation, scope.InstallPlanSHA256 = node.installation, node.pin.InstallPlanSHA256
		e, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
		if err != nil {
			t.Fatal(err)
		}
		scope.Installation.Enrollment, err = node.pin.enrollmentDigest(ctx, node.nodes, node.want, scope, e)
		if err != nil {
			t.Fatal(err)
		}
		pins := scope.Installation
		local := teardownproof.Installation{
			NodeID: scope.NodeID, PlanDigest: scope.InstallPlanSHA256, DataIdentity: pins.DataIdentity,
			PlanFile: hex.EncodeToString(pins.PlanFile[:]), Intent: hex.EncodeToString(pins.Intent[:]), Complete: hex.EncodeToString(pins.Complete[:]),
		}
		issuer, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		export, approve := testExportApprovals(t, f.Owner, scope, tip)
		pub, witness, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[[32]byte]bool{}
		check := func(name string, retained teardownAssignmentAnchor, approved *approvedTeardownExport, accept bool) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				if name == "wrong_successor" {
					// Even a matching external pin and a valid signature cannot
					// replace the actual successor in the restricted SQL reader.
					retained.Hash[0] ^= 1
				}
				idle := func(step context.Context) {
					t.Helper()
					if step.Err() != nil || pool.Stats().InUse != 0 || f.Owner.Stats().InUse != 0 {
						t.Fatal("callback outside review window or with SQL connection held")
					}
				}
				locks, fetches, revisions := 0, 0, 0
				locked := func(step context.Context) (teardownproof.Installation, error) {
					idle(step)
					locks++
					got := local
					if name == "changed_local" && locks == 2 {
						got.DataIdentity[0] ^= 1
					}
					return got, nil
				}
				revision := func(step context.Context) (teardownReviewScope, error) {
					idle(step)
					revisions++
					return scope, nil
				}
				authority := teardownAssignmentAuthority{Retained: retained, Witness: pub}
				authority.Fetch = func(step context.Context, id string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
					idle(step)
					if id != scope.NodeID || nonce == [32]byte{} || seen[nonce] {
						t.Fatal("unexpected witness request")
					}
					seen[nonce] = true
					fetches++
					head := retained
					if fetches == 2 {
						switch name {
						case "rollback":
							head = tip
						case "authority_refusal":
							return teardownAssignmentAnchor{}, nil, ErrConflict
						}
					}
					body, err := json.Marshal(head)
					if err != nil {
						t.Fatal(err)
					}
					msg := append([]byte(assignmentHeadDomain), nonce[:]...)
					return head, ed25519.Sign(witness, append(msg, body...)), nil
				}
				source := node.pin.coldInstallationSource(node.nodes, node.want, scope, revision, s, pool, authority, approved, locked)
				if source == nil {
					t.Fatal("missing cold installation source")
				}
				got, err := source(ctx)
				idle(ctx)
				if accept {
					if err != nil || got != scope || locks != 2 || fetches != 2 || revisions != 2 {
						t.Fatal("incomplete cold review", err, locks, fetches, revisions)
					}
					return
				}
				if got != (teardownReviewScope{}) || err != ErrConflict {
					t.Fatal("failed review returned a scope or wrong error", err)
				}
				switch name {
				case "changed_local":
					if locks != 2 || fetches != 2 {
						t.Fatal("missing final local observation", locks, fetches)
					}
				case "rollback", "authority_refusal":
					if fetches != 2 {
						t.Fatal("missing final authority challenge", fetches)
					}
				default:
					if fetches != 1 {
						t.Fatal("expected refusal during SQL comparison", fetches)
					}
				}
			})
		}
		check("predecessor", tip, nil, true)
		revision := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		signed, err := s.reviewTeardownJournal(ctx, revision, func(_ context.Context, b []byte) ([]byte, error) {
			return ed25519.Sign(key, b), nil
		}, time.Now)
		if err != nil || signed == nil {
			t.Fatal("paired review", err)
		}
		out, state, err := s.releaseTeardownPairsWithRefresh(ctx, NewStore(pool), issuer, export, revision, *signed, approve)
		if err != nil || out == nil || state == nil || state.expected.Successor.Seq != tip.Seq+1 {
			t.Fatal("expected one approved append", err)
		}
		approved, err := export.verify(state.candidate, state.approvals)
		if err != nil {
			t.Fatal(err)
		}
		head := state.expected.Successor
		check("successor", head, approved, true)
		check("stale_predecessor", tip, nil, false)
		check("missing_approval", head, nil, false)
		for _, name := range []string{"rollback", "wrong_successor", "changed_local", "authority_refusal"} {
			check(name, head, approved, false)
		}
		setAdmin := func(enabled bool) {
			t.Helper()
			res, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=$1 WHERE id=$2 AND platform_admin<>$1", enabled, export.SecondAdmin)
			if err != nil {
				t.Fatal(err)
			}
			if count, err := res.RowsAffected(); err != nil || count != 1 {
				t.Fatal("expected one administrator change", count, err)
			}
		}
		setAdmin(false)
		check("admin_demoted", head, approved, false)
		setAdmin(true)
		check("restored", head, approved, true)
	}
	checkMixedSnapshotOwnersOnNode(t, "authorized", inspect, node.store, t.Context(), node.template, node.receipt, node.cert)
}
