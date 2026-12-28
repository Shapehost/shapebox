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

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Use a real redeemed ticket, cold source and fork, and the single approved
// audit append. Only the locked local observation and witness are simulated.
func TestTeardownColdInstallationSource(t *testing.T) {
	checkColdInstallation(t, "", "", nil)
}

func TestTeardownColdPairedHandoff(t *testing.T) {
	for _, name := range []string{"exact", "missing_successor", "invalid_successor", "cancelled_after_commit", "replayed_custody", "late_custody_change", "recovery_custody_change"} {
		t.Run(name, func(t *testing.T) { checkColdInstallation(t, name, "", nil) })
	}
}

// The isolated child holds the same DATA lock from the first enrolled
// comparison through the committed audit successor and recovery read.
func TestTeardownJointColdPairedHandoff(t *testing.T) {
	child := jointInventoryChild(t)
	for _, name := range []string{"exact", "drift_after_commit"} {
		t.Run(name, func(t *testing.T) { checkColdInstallation(t, name, child, nil) })
	}
}

// Retain the approved observation once at commit. Only challenges may
// cross to the reader thereafter, including on issuer recovery.
type coldPublicationFixture struct {
	fault         func(string)
	owner, reader *Store
	authority     teardownAssignmentAuthority
	pins          teardownExportPins
	inventory     teardownSignedReview
	approvals     [2][]byte
}

type coldRetentionFixture struct {
	assignment teardownAssignmentAuthority
	provision  func(context.Context, *Store, teardownReviewScope, teardownAssignmentAnchor, teardownAssignmentAnchor, *approvedTeardownExport)
	fault      func(string)
	publish    func(context.Context, coldPublicationFixture) coldRetentionReply
	public     [32]byte
	retain     func(teardownExportPins, teardownproof.PairedRevalidation, [32]byte, [32]byte, teardownReviewSigner) coldRetentionReply
}
type coldRetentionReply func(context.Context, [32]byte) (teardownAssignmentAnchor, []byte, error)

func checkColdInstallation(t *testing.T, handoff, child string, fixture *coldRetentionFixture) {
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
			checkColdPairedHandoff(t, handoff, ctx, s, NewStore(pool), node, scope, key, local, fixture)
			return
		}
		issuer, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		export, approve := testExportApprovals(t, f.Owner, scope, tip)
		pub, witness, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[[32]byte]bool{}
		setAdmin := func(t *testing.T, actor string, enabled bool) {
			t.Helper()
			res, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=$1 WHERE id=$2 AND platform_admin<>$1", enabled, actor)
			if err != nil {
				t.Fatal(err)
			}
			if count, err := res.RowsAffected(); err != nil || count != 1 {
				t.Fatal("expected one administrator change", count, err)
			}
		}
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
					if locks == 2 {
						switch name {
						case "late_append":
							tx, err := f.Owner.BeginTx(step, nil)
							if err != nil {
								t.Fatal(err)
							}
							event := audit.Admin(scope.Actor, "node.revoke", audit.OutcomeSucceeded).Target("", "other").With("previous_state", "Validating")
							if err = audit.RecordAndCommit(step, tx, event); err != nil {
								t.Fatal(err)
							}
						case "late_actor_demoted":
							setAdmin(t, scope.Actor, false)
							t.Cleanup(func() { setAdmin(t, scope.Actor, true) })
						case "late_admin_demoted":
							setAdmin(t, export.SecondAdmin, false)
							t.Cleanup(func() { setAdmin(t, export.SecondAdmin, true) })
						}
					}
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
				case "changed_local", "late_append", "late_actor_demoted", "late_admin_demoted":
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
		var approved *approvedTeardownExport
		var observe teardownReviewSource
		var challenges map[[32]byte]bool
		if processInventoryBridge {
			var authority teardownAssignmentAuthority
			authority, challenges = restartSnapshotWitness(t, f.Owner, pool, ctx, scope, tip, &approved)
			observe = jointEnrolledSource(authority, node, pool, &scope, local, tip, &approved)
			if got, err := observe(ctx); err != nil || got != scope || len(challenges) != 2 {
				t.Fatal("detached predecessor", err)
			}
		}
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
		approved, err = export.verify(state.candidate, state.approvals)
		if err != nil {
			t.Fatal(err)
		}
		head := state.expected.Successor
		check("successor", head, approved, true)
		if observe != nil {
			if got, err := observe(ctx); err != nil || got != scope || len(challenges) != 4 {
				t.Fatal("detached successor", err)
			}
			saved := approved
			approved = nil
			if got, err := observe(ctx); err != ErrConflict || got != (teardownReviewScope{}) || len(challenges) != 5 {
				t.Fatal("missing approval returned enrollment evidence", err)
			}
			approved = saved
			if got, err := observe(ctx); err != nil || got != scope || len(challenges) != 7 {
				t.Fatal("detached approval recovery", err)
			}
			t.Log("detached enrollment observer verified both phases and withheld evidence without approval")
		}
		check("stale_predecessor", tip, nil, false)
		check("missing_approval", head, nil, false)
		for _, name := range []string{"rollback", "wrong_successor", "changed_local", "authority_refusal"} {
			check(name, head, approved, false)
		}
		for _, tc := range []struct{ actor, demoted, restored, late string }{
			{export.SecondAdmin, "admin_demoted", "restored", "late_admin_demoted"},
			{scope.Actor, "actor_demoted", "actor_restored", "late_actor_demoted"},
		} {
			setAdmin(t, tc.actor, false)
			check(tc.demoted, head, approved, false)
			setAdmin(t, tc.actor, true)
			check(tc.restored, head, approved, true)
			check(tc.late, head, approved, false)
			if _, got := testAssignmentHeads(t, f.Owner, ctx, scope); got != head {
				t.Fatal("role checks changed audit history")
			}
		}
		check("late_append", head, approved, false)
	}
	checkMixedSnapshotOwnersOnNode(t, "authorized", inspect, node.store, t.Context(), node.template, node.receipt, node.cert)
	if node.directory != nil {
		node.directory.finish()
	}
}

func checkColdPairedHandoff(t *testing.T, name string, ctx context.Context, s, reader *Store, node enrolledTeardownNode, scope teardownReviewScope, key ed25519.PrivateKey, local teardownproof.Installation, fixture *coldRetentionFixture) {
	t.Helper()
	var issuer teardownAssignmentAuthority
	var tip teardownAssignmentAnchor
	var allNonces map[[32]byte]bool
	processHandoff := fixture != nil && fixture.publish != nil
	if processHandoff {
		_, tip = testAssignmentHeads(t, s.db, ctx, scope)
		fixture.provision(ctx, reader, scope, tip, tip, nil)
		issuer = fixture.assignment
		allNonces = map[[32]byte]bool{}
		issuer.Fetch = func(step context.Context, id string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			if id != scope.NodeID || nonce == [32]byte{} || allNonces[nonce] || reader.db.Stats().InUse != 0 || s.db.Stats().InUse != 0 {
				t.Fatal("unexpected process witness challenge")
			}
			allNonces[nonce] = true
			return fixture.assignment.Fetch(step, id, nonce)
		}
	} else {
		issuer, tip, allNonces = testAssignmentAuthority(t, s.db, reader.db, ctx, scope)
	}
	// Count issuer challenges separately from the publisher's. Both use the
	// same witness, which independently rejects reuse across both callers.
	publisher := issuer
	fetch := issuer.Fetch
	nonces := map[[32]byte]bool{}
	issuer.Fetch = func(step context.Context, id string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		nonces[nonce] = true
		return fetch(step, id, nonce)
	}
	issuer.Retained = tip
	idle := func(step context.Context) {
		t.Helper()
		if step.Err() != nil || reader.db.Stats().InUse != 0 || s.db.Stats().InUse != 0 {
			t.Fatal("external observation expired or holding a SQL connection")
		}
	}
	var enrollmentApproval *approvedTeardownExport
	var enrollmentChallenges map[[32]byte]bool
	var enrollmentKey [32]byte
	var observeEnrollment teardownReviewSource
	if processHandoff {
		var witness teardownAssignmentAuthority
		witness, enrollmentChallenges = restartSnapshotWitness(t, s.db, reader.db, ctx, scope, tip, &enrollmentApproval)
		enrollmentKey = [32]byte(witness.Witness)
		if enrollmentKey == [32]byte(issuer.Witness) || enrollmentKey == scope.Key || enrollmentKey == fixture.public {
			t.Fatal("shared enrollment witness key")
		}
		observeEnrollment = jointEnrolledSource(witness, node, reader.db, &scope, local, tip, &enrollmentApproval)
	}
	revision := func(step context.Context) (teardownReviewScope, error) {
		idle(step)
		if processHandoff {
			before := len(enrollmentChallenges)
			got, err := observeEnrollment(step)
			if err != nil || got != scope || len(enrollmentChallenges) != before+2 {
				t.Fatal("incomplete cold enrollment revision", before, len(enrollmentChallenges), err)
			}
			return got, nil
		}
		return scope, nil
	}
	signed, err := s.reviewTeardownJournal(ctx, revision, func(_ context.Context, b []byte) ([]byte, error) {
		return ed25519.Sign(key, b), nil
	}, time.Now)
	if err != nil || signed == nil {
		t.Fatal("paired review", err)
	}
	var export teardownExportPins
	var approve teardownExportApprover
	if processHandoff {
		var freeze func()
		export, freeze, approve = detachedExportApprovals(t, s.db, reader.db, scope, tip, func(teardownAssignmentAnchor) teardownAssignmentReview {
			return teardownAssignmentReview{inventory: *signed}
		}, -1)
		if enrollmentKey == export.Keys[0] || enrollmentKey == export.Keys[1] {
			t.Fatal("enrollment witness also approves disclosure")
		}
		freeze()
	} else {
		export, approve = testExportApprovals(t, s.db, scope, tip)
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
	// Simulate custody by retaining the independently observed committed
	// row and original approvals. No proposed head crosses the challenge.
	var public [32]byte
	var secret ed25519.PrivateKey
	if fixture != nil && fixture.public != [32]byte{} {
		public = fixture.public
	} else {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		public, secret = [32]byte(pub), priv
		defer clear(secret)
	}
	var saved teardownproof.PairedRevalidation
	var firstSig []byte
	recovering := false
	custodyNonces := map[[32]byte]bool{}
	custodian := coldSuccessorCustodian{key: [32]byte(public), witness: [32]byte(issuer.Witness),
		observe: func(step context.Context) (teardownExportPins, teardownproof.PairedRevalidation, error) {
			idle(step)
			current := saved
			if !recovering && (name == "invalid_successor" || name == "late_custody_change" && calls == 2) ||
				recovering && name == "recovery_custody_change" && calls == 4 {
				current.Successor.Hash[0] ^= 1
			}
			return export, current, nil
		},
		sign: func(step context.Context, msg []byte) ([]byte, error) {
			idle(step)
			return ed25519.Sign(secret, msg), nil
		},
	}
	reply := custodian.reply
	handoff.custody = coldSuccessorCustody{key: [32]byte(public), fetch: func(step context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		idle(step)
		if nonce == [32]byte{} || custodyNonces[nonce] {
			t.Fatal("repeated custody challenge")
		}
		custodyNonces[nonce] = true
		calls++
		if calls == 1 {
			if reads != 6 || len(nonces) != 9 || approvals != 1 {
				t.Fatal("incomplete predecessor checks", calls, reads, len(nonces), approvals)
			}
			checked, err := export.verify(teardownAssignmentReview{inventory: *signed}, retained)
			if err != nil {
				t.Fatal(err)
			}
			head := committed()
			if processHandoff {
				// Signing reads the scope twice. Each of three predecessor
				// installation checks reads it before and after observation.
				if len(enrollmentChallenges) != 2*(2+3*2) {
					t.Fatal("incomplete predecessor enrollment checks", len(enrollmentChallenges))
				}
				enrollmentApproval = checked
				t.Logf("cold handoff verified detached approvals scenario=%s joint=%t", name, node.directory != nil)
				// Simulate a separately retained commit observation. Never adopt the
				// response to a publisher challenge as the retained successor.
				publisher.Retained = head
				fixture.provision(step, reader, scope, tip, head, checked)
				reply = fixture.publish(step, coldPublicationFixture{fault: fixture.fault,
					owner: s, reader: reader, authority: publisher, pins: export, inventory: *signed, approvals: retained})
				if reply == nil || len(allNonces) < len(nonces)+2 {
					t.Fatal("missing publication checks")
				}
			} else {
				saved = checked.pairedObservation(head)
				if fixture != nil {
					reply = fixture.retain(export, saved, custodian.key, custodian.witness, custodian.sign)
					saved = teardownproof.PairedRevalidation{}
				}
			}
			switch name {
			case "drift_after_commit":
				node.directory.drift()
			case "missing_successor":
				return teardownAssignmentAnchor{}, nil, ErrConflict
			case "cancelled_after_commit":
				cancel()
				return teardownAssignmentAnchor{}, nil, ErrConflict
			}
		}
		if !recovering && calls == 2 {
			if reads != 8 || len(nonces) != 13 {
				t.Fatal("custody refreshed before successor comparison")
			}
			if name == "replayed_custody" {
				return saved.Successor, firstSig, nil
			}
		}
		head, sig, err := reply(step, nonce)
		if calls == 1 {
			firstSig = bytes.Clone(sig)
		}
		return head, sig, err
	}}
	for _, key := range [][32]byte{[32]byte(issuer.Witness), export.Keys[0], export.Keys[1], scope.Key} {
		bad := handoff
		bad.custody.key = key
		if out, state, err := s.releaseColdTeardownPairs(ctx, reader, issuer, export, bad, *signed, authorize); err != ErrConflict || out != nil || state != nil || reads != 0 || approvals != 0 || calls != 0 {
			t.Fatal("shared key reached release")
		}
	}
	out, state, err := release(request)
	wantCalls := 1
	releaseOK := name == "exact" || name == "recovery_custody_change" || name == "restart" || name == "process_restart" || name == "pin_drift" || name == "seed_drift" ||
		name == "missing_at_recovery" || name == "changed_at_recovery"
	if releaseOK || name == "replayed_custody" || name == "late_custody_change" || name == "replaced_during_sign" || name == "lost_reply" {
		wantCalls = 2
	}
	if calls != wantCalls {
		t.Fatal("postcommit observations", calls, wantCalls, err)
	}
	head := committed()
	if releaseOK {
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
	if out, state, err := release(ctx); err == nil || out != nil || state != nil || calls != wantCalls || approvals != 1 {
		t.Fatal("consumed predecessor reached a second disclosure", err)
	}

	// Retry observation using the original signed bytes and approvals.
	// Even after a withheld response this must not append another event.
	checked, err := export.verify(teardownAssignmentReview{inventory: *signed}, retained)
	if err != nil {
		t.Fatal(err)
	}
	recovering = true
	beforeRecovery := reads
	recovered, err := s.recoverColdTeardownPairs(ctx, reader, issuer, export, handoff, *signed, retained)
	earlyRefusal := name == "pin_drift" || name == "seed_drift" || name == "missing_at_recovery" || name == "changed_at_recovery"
	if earlyRefusal {
		if err != ErrConflict || recovered != nil || reads != beforeRecovery {
			t.Fatal("invalid retention reached installation review or released state", err, reads)
		}
	} else if name == "drift_after_commit" || name == "recovery_custody_change" {
		if err != ErrConflict || recovered != nil || reads <= beforeRecovery {
			t.Fatal("failed recovery disclosed state or missed recheck", err, reads)
		}
	} else if err != nil || recovered == nil || recovered.expected != checked.pairedObservation(head) {
		t.Fatal("recovery from retained issuer evidence", err)
	}
	wantCalls += 2
	if earlyRefusal || name == "drift_after_commit" {
		wantCalls--
	}
	if calls != wantCalls || committed() != head || approvals != 1 {
		t.Fatal("incomplete recovery or repeated disclosure", calls, approvals)
	}
	if processHandoff {
		// Two revisions bracket the successor. Retrying the consumed
		// predecessor stops after one revision. Invalid custody stops
		// recovery before either of its two revisions.
		want := 16 + 2*(2+1)
		if !earlyRefusal {
			want += 2 * 2
		}
		if len(enrollmentChallenges) != want {
			t.Fatal("unexpected successor enrollment checks", len(enrollmentChallenges), want)
		}
		enrollmentApproval = nil
		if got, err := observeEnrollment(ctx); err != ErrConflict || got != (teardownReviewScope{}) || len(enrollmentChallenges) != want+1 {
			t.Fatal("successor enrollment exposed without approval", err)
		}
		enrollmentApproval = checked
		if got, err := revision(ctx); err != nil || got != scope || len(enrollmentChallenges) != want+3 {
			t.Fatal("failed to restore approved enrollment", err)
		}
		t.Logf("cold enrollment revisions verified and missing approval refused scenario=%s joint=%t challenges=%d", name, node.directory != nil, len(enrollmentChallenges))
	}
	auditChainVerifies(t, ctx, s.db)
}
