//go:build integration

package machines

import (
	"bytes"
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
	checkColdInstallation(t, "", "")
}

func TestTeardownColdPairedHandoff(t *testing.T) {
	for _, name := range []string{"exact", "missing_successor", "invalid_successor", "cancelled_after_commit"} {
		t.Run(name, func(t *testing.T) { checkColdInstallation(t, name, "") })
	}
}

// The isolated child holds the same DATA lock from the first enrolled
// comparison through the committed audit successor and recovery read.
func TestTeardownJointColdPairedHandoff(t *testing.T) {
	child := jointInventoryChild(t)
	for _, name := range []string{"exact", "drift_after_commit"} {
		t.Run(name, func(t *testing.T) { checkColdInstallation(t, name, child) })
	}
}

func checkColdInstallation(t *testing.T, handoff, child string) {
	t.Helper()
	f, _, pool := assignmentReaderFixture(t)
	var node enrolledTeardownNode
	if child == "" {
		node = newEnrolledTeardownNode(t, t.Context(), f.Owner, "")
	} else {
		node = newEnrolledTeardownNodeWithPins(t, t.Context(), f.Owner, func(nodeID string) (*enrolledDirectory, teardownInstallationPins, string) {
			return openInstallationDirectory(t, child, nodeID, "TestTeardownColdDirectoryChild", "cold-directory")
		})
	}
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
		if handoff != "" {
			checkColdPairedHandoff(t, handoff, ctx, s, NewStore(pool), node, scope, key, local)
			return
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
	if node.directory != nil {
		node.directory.finish()
	}
}

func checkColdPairedHandoff(t *testing.T, name string, ctx context.Context, s, reader *Store, node enrolledTeardownNode, scope teardownReviewScope, key ed25519.PrivateKey, local teardownproof.Installation) {
	t.Helper()
	issuer, tip, nonces := testAssignmentAuthority(t, s.db, reader.db, ctx, scope)
	issuer.Retained = tip
	export, approve := testExportApprovals(t, s.db, scope, tip)
	idle := func(step context.Context) {
		t.Helper()
		if step.Err() != nil || reader.db.Stats().InUse != 0 || s.db.Stats().InUse != 0 {
			t.Fatal("external observation expired or holding a SQL connection")
		}
	}
	revision := func(step context.Context) (teardownReviewScope, error) {
		idle(step)
		return scope, nil
	}
	signed, err := s.reviewTeardownJournal(ctx, revision, func(_ context.Context, b []byte) ([]byte, error) {
		return ed25519.Sign(key, b), nil
	}, time.Now)
	if err != nil || signed == nil {
		t.Fatal("paired review", err)
	}

	// Simulate custody observing the committed export separately from
	// the challenge responder. Neither callback receives a proposed hash.
	committed := func() teardownAssignmentAnchor {
		t.Helper()
		var hash []byte
		head := tip
		err := s.db.QueryRowContext(ctx, `SELECT a.seq,a.row_hash FROM audit_events a
 JOIN audit_chain_head h ON h.seq=a.seq AND h.row_hash=a.row_hash
 WHERE a.action='node.inventory.export' AND a.target_id=$1 AND a.operation_id=$2
 AND (SELECT count(*) FROM audit_events WHERE action='node.inventory.export')=1`, scope.NodeID, scope.Challenge).Scan(&head.Seq, &hash)
		if err != nil || head.Seq != tip.Seq+1 || len(hash) != 32 || bytes.Equal(hash, tip.Hash[:]) {
			t.Fatal("expected exactly one committed disclosure at the successor", err)
		}
		head.Hash = [32]byte(hash)
		return head
	}
	reads, calls, approvals := 0, 0, 0
	locked := func(step context.Context) (teardownproof.Installation, error) {
		idle(step)
		reads++
		if node.directory != nil {
			got := node.directory.observe()
			if got != local || step.Err() != nil {
				return teardownproof.Installation{}, ErrConflict
			}
			return got, nil
		}
		return local, nil
	}
	handoff := coldTeardownHandoff{pin: node.pin, nodes: node.nodes, want: node.want, revision: revision, locked: locked}
	var retained [2][]byte
	authorize := func(step context.Context, b []byte) ([2][]byte, error) {
		idle(step)
		approvals++
		sigs, err := approve(step, b)
		retained = [2][]byte{bytes.Clone(sigs[0]), bytes.Clone(sigs[1])}
		return sigs, err
	}
	release := func(step context.Context) (*teardownSignedReview, *pairedRevalidation, error) {
		return s.releaseColdTeardownPairs(step, reader, issuer, export, handoff, *signed, authorize)
	}
	if out, state, err := release(ctx); err != ErrConflict || out != nil || state != nil || approvals != 0 || reads != 0 {
		t.Fatal("missing custody reader reached release", err)
	}
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	handoff.successor = func(step context.Context) (teardownAssignmentAnchor, error) {
		idle(step)
		calls++
		if calls != 1 || reads != 6 || len(nonces) != 9 || approvals != 1 {
			t.Fatal("incomplete predecessor checks", calls, reads, len(nonces), approvals)
		}
		head := committed()
		switch name {
		case "drift_after_commit":
			// The child replaces the installer plan with byte-identical contents
			// only after an independent SQL read found the committed disclosure.
			node.directory.drift()
		case "missing_successor":
			return teardownAssignmentAnchor{}, ErrConflict
		case "invalid_successor":
			// Preserve the exact sequence and installation, substitute only the hash.
			head.Hash[0] ^= 1
		case "cancelled_after_commit":
			cancel()
		}
		return head, nil
	}
	out, state, err := release(request)
	if calls != 1 {
		t.Fatal("missing postcommit observation", err)
	}
	head := committed()
	if name == "exact" {
		if err != nil || out == nil || state == nil || state.expected.Successor != head ||
			!bytes.Equal(out.Body, signed.Body) || !bytes.Equal(out.Signature, signed.Signature) || reads != 8 || len(nonces) != 13 {
			t.Fatal("incomplete successor review", reads, len(nonces), err)
		}
	} else if err != ErrConflict || out != nil || state != nil {
		t.Fatal("failed handoff exposed review or issuer state", err)
	}
	if name == "drift_after_commit" && reads != 7 {
		t.Fatal("missing failed successor read", reads)
	}
	if out, state, err := release(ctx); err == nil || out != nil || state != nil || calls != 1 || approvals != 1 {
		t.Fatal("consumed predecessor reached a second disclosure", err)
	}

	// Retry observation using the original signed bytes and approvals.
	// Even after a withheld response this must not append another event.
	checked, err := export.verify(teardownAssignmentReview{inventory: *signed}, retained)
	if err != nil {
		t.Fatal(err)
	}
	after := issuer
	after.Retained = head
	source := node.pin.coldInstallationSource(node.nodes, node.want, scope, revision, s, reader.db, after, checked, locked)
	expected := checked.pairedObservation(head)
	beforeRecovery := reads
	recovered, err := s.recoverPairedRevalidation(ctx, reader, issuer, source, export, [32]byte(issuer.Witness), expected, *signed, retained)
	if name == "drift_after_commit" {
		if err != ErrConflict || recovered != nil || reads <= beforeRecovery || committed() != head {
			t.Fatal("changed installation recovered issuer state or missed recheck", err, reads)
		}
	} else if err != nil || recovered == nil || recovered.expected != expected || committed() != head {
		t.Fatal("recovery from retained issuer evidence", err)
	}
	auditChainVerifies(t, ctx, s.db)
}
