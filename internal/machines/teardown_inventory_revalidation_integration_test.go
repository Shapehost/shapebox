//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestTeardownInventoryRevalidation(t *testing.T) {
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
		authority, tip, nonces := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		p, approve := testExportApprovals(t, f.Owner, scope, tip)
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		reader := NewStore(pool)
		handoff, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, p, source, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, approve)
		if err != nil || handoff == nil {
			t.Fatal(err)
		}
		authority.Retained = tip
		response := handoff.revalidation
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		pk := [32]byte(public)
		signs := 0
		var during func()
		sign := func(_ context.Context, b []byte) ([]byte, error) {
			if pool.Stats().InUse != 0 || f.Owner.Stats().InUse != 0 {
				t.Fatal("SQL connection held while signing")
			}
			signs++
			sig := ed25519.Sign(private, b)
			if during != nil {
				during()
				during = nil
			}
			return sig, nil
		}
		exec := func(q string, args ...any) {
			t.Helper()
			res, err := f.Owner.ExecContext(ctx, q, args...)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		refuse := func(name string, r teardownRevalidation, nonce, verification [32]byte, expectedSigns int) {
			t.Helper()
			n := signs
			got, sig, err := r.answer(ctx, s, reader, authority, source, verification, sign, nonce)
			if err == nil || sig != nil || got != (teardownproof.Revalidation{}) || signs != n+expectedSigns {
				t.Fatal("unexpected response", name, signs-n, err)
			}
		}
		// Simulate the handoff recipient overwriting the delivered buffer.
		handoff.inventory.Body[0] ^= 1
		handoff.inventory.Signature[0] ^= 1
		before := len(nonces)
		got, sig, err := response.answer(ctx, s, reader, authority, source, pk, sign, [32]byte{1})
		if err != nil || got != response.expected || got.Successor != handoff.successor || signs != 1 || len(nonces) != before+4 {
			t.Fatal("response", err)
		}
		msg, err := got.Message([32]byte{1})
		if err != nil || !ed25519.Verify(public, msg, sig) {
			t.Fatal("wrong detached signature", err)
		}
		replay, err := got.Message([32]byte{2})
		if err != nil || ed25519.Verify(public, replay, sig) {
			t.Fatal("accepted replay", err)
		}
		t.Run("assignment_plan", func(t *testing.T) {
			checkpoint, err := json.Marshal(response.expected.Successor)
			if err != nil {
				t.Fatal(err)
			}
			install := p.Scope.Installation
			plan := teardownproof.AssignmentPlan{
				Plan: [32]byte{1}, Request: [32]byte{2}, Graph: [32]byte{3}, ResponseKey: pk,
				Signature: sha256.Sum256(response.candidate.inventory.Signature), Checkpoint: sha256.Sum256(checkpoint),
				PlanFile: install.PlanFile, Intent: install.Intent, Complete: install.Complete, DataIdentity: install.DataIdentity,
			}
			pin, err := response.expected.PlanCommitment(plan)
			if err != nil {
				t.Fatal(err)
			}
			reads := 0
			custody := func(context.Context) ([32]byte, error) {
				if pool.Stats().InUse != 0 || f.Owner.Stats().InUse != 0 {
					t.Fatal("SQL connection held during custody check")
				}
				reads++
				return pin, nil
			}
			nonce := [32]byte{20}
			start := len(nonces)
			got, sig, err := response.answerPlan(ctx, s, reader, authority, source, pk, sign, nonce, plan, custody)
			if err != nil || got != response.expected || reads != 4 || len(nonces) != start+8 {
				t.Fatal("plan response", err, reads, len(nonces)-start)
			}
			message, err := got.PlanMessage(plan, nonce)
			if err != nil || !ed25519.Verify(public, message, sig) {
				t.Fatal("wrong plan signature", err)
			}
			plain, err := got.Message(nonce)
			if err != nil || ed25519.Verify(public, plain, sig) {
				t.Fatal("plan signature crossed domains", err)
			}
			t.Run("pre_apply", func(t *testing.T) {
				// Reuse the review nonce so only the purpose separates the signatures.
				preMessage, err := response.expected.PreApplyMessage(plan, nonce)
				if err != nil || ed25519.Verify(public, preMessage, sig) {
					t.Fatal("review signature accepted for pre-apply", err)
				}
				t.Run("stable", func(t *testing.T) {
					n, r, w := signs, reads, len(nonces)
					result, signature, err := response.answerPreApply(ctx, s, reader, authority, source, pk, sign, nonce, plan, custody)
					if err != nil || result != response.expected || signs-n != 1 || reads-r != 4 || len(nonces)-w != 8 {
						t.Fatal("pre-apply response", err, signs-n, reads-r, len(nonces)-w)
					}
					if !ed25519.Verify(public, preMessage, signature) || ed25519.Verify(public, message, signature) || ed25519.Verify(public, plain, signature) {
						t.Fatal("wrong pre-apply signature domain")
					}
				})
				for _, tc := range []struct {
					name, actor string
					atSign      bool
				}{
					{"first_admin_before", p.Scope.Actor, false},
					{"first_admin_during", p.Scope.Actor, true},
					{"second_admin_before", p.SecondAdmin, false},
					{"second_admin_during", p.SecondAdmin, true},
					{"custody_before", "", false},
					{"custody_during", "", true},
				} {
					t.Run(tc.name, func(t *testing.T) {
						change := func() {
							if tc.actor == "" {
								pin[0] ^= 1
								t.Cleanup(func() { pin[0] ^= 1 })
								return
							}
							exec("UPDATE auth_users SET platform_admin=false WHERE id=$1 AND platform_admin", tc.actor)
							t.Cleanup(func() {
								exec("UPDATE auth_users SET platform_admin=true WHERE id=$1 AND NOT platform_admin", tc.actor)
							})
						}
						wantSigns := 0
						if tc.atSign {
							wantSigns = 1
							during = change
							defer func() { during = nil }()
						} else {
							change()
						}
						n := signs
						result, signature, err := response.answerPreApply(ctx, s, reader, authority, source, pk, sign, nonce, plan, custody)
						if err == nil || result != (teardownproof.Revalidation{}) || signature != nil || signs-n != wantSigns || during != nil || ctx.Err() != nil {
							t.Fatal("unexpected pre-apply response", err, signs-n, ctx.Err())
						}
					})
				}
			})
			t.Run("held_record", func(t *testing.T) {
				switch runtime.GOOS {
				case "windows", "plan9", "js", "wasip1":
					t.Skip("protected assignment record requires Unix")
				}
				raw, err := response.expected.EncodeAssignmentRecord(plan)
				if err != nil {
					t.Fatal(err)
				}
				recordPin := sha256.Sum256(raw)
				stale := plan
				stale.Graph[0] ^= 1
				old, err := response.expected.EncodeAssignmentRecord(stale)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := response.expected.DecodeAssignmentRecord(old, sha256.Sum256(old)); err != nil || got != stale {
					t.Fatal("invalid stale record control", err)
				}
				for _, tc := range []struct {
					name                        string
					replaceAt, witnesses, signs int
				}{
					{"stale_record", 0, 0, 0},
					{"different_request", 0, 0, 0},
					{"replace_at_witness_4", 4, 4, 0},
					{"replace_at_witness_8", 8, 8, 1},
					{"stable", 0, 8, 1},
				} {
					t.Run(tc.name, func(t *testing.T) {
						dir, err := filepath.EvalSymlinks(t.TempDir())
						if err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(dir, 0700); err != nil {
							t.Fatal(err)
						}
						path := filepath.Join(dir, "record")
						next := filepath.Join(dir, "replacement")
						request, data := plan, raw
						switch tc.name {
						case "stale_record":
							// Restore both the old record and matching request.
							// Only the independently retained whole-file pin differs.
							request, data = stale, old
						case "different_request":
							request = stale
						}
						if err := os.WriteFile(path, data, 0600); err != nil {
							t.Fatal(err)
						}
						if tc.replaceAt != 0 {
							if err := os.WriteFile(next, raw, 0600); err != nil {
								t.Fatal(err)
							}
						}
						original, err := os.Stat(path)
						if err != nil {
							t.Fatal(err)
						}
						probe := authority
						calls := 0
						probe.Fetch = func(step context.Context, node string, challenge [32]byte) (teardownAssignmentAnchor, []byte, error) {
							head, sig, err := authority.Fetch(step, node, challenge)
							if err != nil {
								t.Fatal("witness failed", err)
							}
							calls++
							// Replace after the final custody read on this side
							// of signing, before returning a genuine witness reply.
							if calls == tc.replaceAt {
								if err := os.Rename(next, path); err != nil {
									t.Fatal(err)
								}
							}
							return head, sig, nil
						}
						nonce[0]++
						before := signs
						got, sig, err := response.answerHeldPlan(ctx, s, reader, probe, source, pk, sign, nonce, request, path, recordPin)
						if calls != tc.witnesses || signs-before != tc.signs || ctx.Err() != nil {
							t.Fatal("unexpected witness or signer count", calls, signs-before, err)
						}
						info, statErr := os.Stat(path)
						body, readErr := os.ReadFile(path)
						if statErr != nil || readErr != nil || !bytes.Equal(body, data) || os.SameFile(original, info) != (tc.replaceAt == 0) {
							t.Fatal("unexpected retained file contents or identity", statErr, readErr)
						}
						if tc.name != "stable" {
							if err == nil || got != (teardownproof.Revalidation{}) || sig != nil {
								t.Fatal("returned a response for changed custody")
							}
							return
						}
						message, encodeErr := response.expected.PlanMessage(plan, nonce)
						if err != nil || encodeErr != nil || got != response.expected || !ed25519.Verify(public, message, sig) {
							t.Fatal("valid retained plan refused", err, encodeErr)
						}
					})
				}
			})
			t.Run("issuer_restart", func(t *testing.T) {
				switch runtime.GOOS {
				case "windows", "plan9", "js", "wasip1":
					t.Skip("protected issuer records require Unix")
				}
				raw, anchor, err := response.retainAssignmentIssuer(plan)
				if err != nil {
					t.Fatal(err)
				}
				planRaw, err := response.expected.EncodeAssignmentRecord(plan)
				if err != nil {
					t.Fatal(err)
				}
				if anchor.Pins != p || anchor.Expected != response.expected || anchor.Witness != [32]byte(authority.Witness) ||
					anchor.ResponseKey != pk || anchor.RecordSHA256 != sha256.Sum256(raw) || anchor.PlanSHA256 != sha256.Sum256(planRaw) {
					t.Fatal("issuer did not retain the original independent pins")
				}
				anchorRaw, anchorPin, err := anchor.encode()
				if err != nil || anchorPin != sha256.Sum256(anchorRaw) {
					t.Fatal("invalid saved anchor", err)
				}
				// Separate parents isolate the directory metadata checks
				// for each of the three held records.
				writePrivate := func(t *testing.T, data []byte) (string, os.FileInfo) {
					t.Helper()
					dir, err := filepath.EvalSymlinks(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(dir, 0700); err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(dir, "record")
					if err := os.WriteFile(path, data, 0600); err != nil {
						t.Fatal(err)
					}
					info, err := os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					return path, info
				}
				for _, tc := range []struct {
					name                        string
					replaceAt, witnesses, signs int
				}{
					{"swapped_approvals", 0, 0, 0},
					{"wrong_enrollment", 0, 0, 0},
					{"wrong_witness", 0, 0, 0},
					{"changed_successor", 0, 0, 0},
					{"stale_plan_pin", 0, 0, 0},
					{"replace_at_witness_4", 4, 4, 0},
					{"replace_at_witness_8", 8, 8, 1},
					{"stale_anchor_pin", 0, 0, 0},
					{"replace_anchor_at_witness_4", 4, 4, 0},
					{"replace_anchor_at_witness_8", 8, 8, 1},
					{"stable", 0, 8, 1},
				} {
					t.Run(tc.name, func(t *testing.T) {
						held, data := anchor, raw
						switch tc.name {
						case "swapped_approvals":
							swapped := [2][]byte{response.approvals[1], response.approvals[0]}
							encoded, digest, err := encodeAssignmentIssuerRecord(response.candidate.inventory, swapped)
							if err != nil || digest == anchor.RecordSHA256 || digest != sha256.Sum256(encoded) {
								t.Fatal("invalid swapped approval control", err)
							}
							data, held.RecordSHA256 = encoded, digest
						case "wrong_enrollment":
							held.Pins.Scope.Installation.Enrollment[0] ^= 1
						case "wrong_witness":
							held.Witness[0] ^= 1
						case "changed_successor":
							held.Expected.Successor.Anchor.Hash[0] ^= 1
						case "stale_plan_pin":
							stale := plan
							stale.Graph[0] ^= 1
							old, err := response.expected.EncodeAssignmentRecord(stale)
							if err != nil {
								t.Fatal(err)
							}
							held.PlanSHA256 = sha256.Sum256(old)
						}
						issuerPath, issuerInfo := writePrivate(t, data)
						planPath, planInfo := writePrivate(t, planRaw)
						anchorPath, anchorInfo := writePrivate(t, anchorRaw)
						target, replacement := issuerPath, raw
						if tc.name == "replace_anchor_at_witness_4" || tc.name == "replace_anchor_at_witness_8" {
							target, replacement = anchorPath, anchorRaw
						}
						next := filepath.Join(filepath.Dir(target), "replacement")
						if tc.replaceAt != 0 {
							if err := os.WriteFile(next, replacement, 0600); err != nil {
								t.Fatal(err)
							}
						}
						probe := authority
						calls := 0
						probe.Fetch = func(step context.Context, node string, challenge [32]byte) (teardownAssignmentAnchor, []byte, error) {
							head, sig, err := authority.Fetch(step, node, challenge)
							if err != nil {
								t.Fatal("witness failed", err)
							}
							calls++
							if calls == tc.replaceAt {
								if err := os.Rename(next, target); err != nil {
									t.Fatal(err)
								}
							}
							return head, sig, nil
						}
						nonce[0]++
						before := signs
						// Exercise deliberately altered in-memory pins directly.
						// For the original pins, restart from the saved anchor.
						answer := held.answerReopenedPlan
						if held == anchor {
							pin := anchorPin
							if tc.name == "stale_anchor_pin" {
								stale := plan
								stale.Graph[0] ^= 1
								_, old, err := response.retainAssignmentIssuer(stale)
								if err != nil {
									t.Fatal(err)
								}
								_, pin, err = old.encode()
								if err != nil || pin == anchorPin {
									t.Fatal("invalid stale anchor control", err)
								}
							}
							file, err := openAssignmentAnchor(ctx, anchorPath, pin)
							if file != nil {
								defer file.close()
							}
							if tc.name == "stale_anchor_pin" {
								if err == nil || file != nil || ctx.Err() != nil {
									t.Fatal("expected rejection of stale anchor pin", err)
								}
								return
							}
							if err != nil || file == nil {
								t.Fatal("valid anchor refused", err)
							}
							answer = file.answerReopenedPlan
						}
						got, sig, err := answer(ctx, s, reader, probe, source, sign, nonce, plan, issuerPath, planPath)
						if calls != tc.witnesses || signs-before != tc.signs || ctx.Err() != nil {
							t.Fatal("unexpected witness or signer count", calls, signs-before, err)
						}
						checkFile := func(path string, original os.FileInfo, want []byte, same bool) {
							t.Helper()
							info, statErr := os.Stat(path)
							body, readErr := os.ReadFile(path)
							if statErr != nil || readErr != nil || !bytes.Equal(body, want) || os.SameFile(original, info) != same {
								t.Fatal("unexpected retained file contents or identity", path, statErr, readErr)
							}
						}
						checkFile(issuerPath, issuerInfo, data, tc.replaceAt == 0 || target != issuerPath)
						checkFile(anchorPath, anchorInfo, anchorRaw, tc.replaceAt == 0 || target != anchorPath)
						checkFile(planPath, planInfo, planRaw, true)
						if tc.name != "stable" {
							if err == nil || got != (teardownproof.Revalidation{}) || sig != nil {
								t.Fatal("returned a response for changed issuer custody")
							}
							return
						}
						message, encodeErr := response.expected.PlanMessage(plan, nonce)
						if err != nil || encodeErr != nil || got != response.expected || !ed25519.Verify(public, message, sig) {
							t.Fatal("valid reopened issuer refused", err, encodeErr)
						}
					})
				}
			})
			reject := func(name string, candidate teardownproof.AssignmentPlan, read assignmentPlanCustody, signed int) {
				t.Helper()
				nonce[0]++
				n := signs
				got, sig, err := response.answerPlan(ctx, s, reader, authority, source, pk, sign, nonce, candidate, read)
				if err == nil || got != (teardownproof.Revalidation{}) || sig != nil || signs != n+signed {
					t.Fatal(name, err, signs-n)
				}
			}
			reject("absent custody", plan, nil, 0)
			changed := plan
			changed.Graph[0] ^= 1
			reject("changed workspace", changed, custody, 0)
			// A matching custody digest alone cannot validate a different
			// installation or signature against the issuer's original pins.
			for field, digest := range map[string]*[32]byte{
				"plan file": &changed.PlanFile, "intent": &changed.Intent, "completion": &changed.Complete,
				"DATA": &changed.DataIdentity, "signature": &changed.Signature, "response key": &changed.ResponseKey,
			} {
				changed = plan
				digest[31] ^= 1
				if *digest == [32]byte{} {
					digest[0] = 1
				}
				substitute, err := response.expected.PlanCommitment(changed)
				if err != nil {
					t.Fatal(err)
				}
				reject(field, changed, func(context.Context) ([32]byte, error) { return substitute, nil }, 0)
			}
			during = func() { pin[0] ^= 1 }
			reject("custody changed during signing", plan, custody, 1)
			pin[0] ^= 1
			// Change live state after signing, during the final external lookup.
			// Keep the signed review and the independent commitment unchanged.
			lastRead := func(name string, change func()) {
				t.Helper()
				reads = 0
				reject(name, plan, func(ctx context.Context) ([32]byte, error) {
					digest, err := custody(ctx)
					if reads == 4 {
						change()
					}
					return digest, err
				}, 1)
				if reads != 4 || ctx.Err() != nil {
					t.Fatal("expected final custody read with a live caller", reads, ctx.Err())
				}
			}
			for _, actor := range []string{p.Scope.Actor, p.SecondAdmin} {
				lastRead("administrator demoted: "+actor, func() {
					exec("UPDATE auth_users SET platform_admin=false WHERE id=$1 AND platform_admin", actor)
				})
				exec("UPDATE auth_users SET platform_admin=true WHERE id=$1 AND NOT platform_admin", actor)
			}
			var released time.Time
			lastRead("reservation restored", func() {
				if err := f.Owner.QueryRowContext(ctx, "SELECT released_at FROM machine_reservations WHERE machine_id=$1", ordinary.MachineID).Scan(&released); err != nil {
					t.Fatal(err)
				}
				exec("UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", ordinary.MachineID)
			})
			exec("UPDATE machine_reservations SET released_at=$1 WHERE machine_id=$2", released, ordinary.MachineID)
			nonce[0]++
			reads = 0
			got, sig, err = response.answerPlan(ctx, s, reader, authority, source, pk, sign, nonce, plan, custody)
			message, encodeErr := response.expected.PlanMessage(plan, nonce)
			if err != nil || encodeErr != nil || reads != 4 || got != response.expected || !ed25519.Verify(public, message, sig) {
				t.Fatal("original state did not recover", err, encodeErr, reads)
			}
		})
		refuse("zero nonce", response, [32]byte{}, pk, 0)
		for _, other := range [][32]byte{p.Scope.Key, p.Keys[0], p.Keys[1], response.witness, {}} {
			refuse("shared verification role", response, [32]byte{3}, other, 0)
		}
		changed := response
		changed.expected.SecondAdmin = "other"
		refuse("wrong approver", changed, [32]byte{4}, pk, 0)
		changed = response
		changed.expected.Successor.Anchor.Hash[0] ^= 1
		refuse("wrong checkpoint", changed, [32]byte{5}, pk, 0)
		during = func() { scope.Installation.Complete[0] ^= 1 }
		refuse("completion changed during signing", response, [32]byte{15}, pk, 1)
		scope.Installation.Complete[0] ^= 1
		during = func() { exec("UPDATE auth_users SET platform_admin=false WHERE id='second'") }
		refuse("demotion during signing", response, [32]byte{6}, pk, 1)
		refuse("demoted", response, [32]byte{7}, pk, 0)
		exec("UPDATE auth_users SET platform_admin=true WHERE id='second'")
		during = func() {
			exec("UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", ordinary.MachineID)
		}
		refuse("reservation during signing", response, [32]byte{8}, pk, 1)
		refuse("reservation restored", response, [32]byte{9}, pk, 0)
		var count int
		if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != 1 {
			t.Fatal("unexpected audit count", count, err)
		}
	})
}

// Keep the successful reader's result fixed while the issuer's database
// advances, as if a change committed between those two snapshots.
func TestTeardownInventoryHandoffIssuerSnapshot(t *testing.T) {
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, _ Command) {
		authority, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		p, approve := testExportApprovals(t, f.Owner, scope, tip)
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		handoff, err := s.reviewAndReleaseTeardownAssignments(ctx, NewStore(pool), authority, p, source, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, approve)
		if err != nil || handoff == nil {
			t.Fatal(err)
		}
		r := handoff.revalidation
		checked, err := p.verify(r.candidate, r.approvals)
		if err != nil {
			t.Fatal(err)
		}
		rebuild := func(h verifiedAssignmentHead) ([]byte, error) {
			return s.teardownInventoryBody(ctx, scope, h, checked.issued, checked.expires, checked)
		}
		refuse := func(name string, h verifiedAssignmentHead) {
			t.Helper()
			if body, err := rebuild(h); err == nil || body != nil {
				t.Fatal("issuer accepted", name)
			}
		}
		accept := func() {
			t.Helper()
			if body, err := rebuild(handoff.successor); err != nil || !bytes.Equal(body, handoff.inventory.Body) {
				t.Fatal("issuer rebuild", err)
			}
		}
		accept()
		wrong := handoff.successor
		wrong.Anchor.Hash[0] ^= 1
		refuse("different hash at the same sequence", wrong)
		if _, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE id='second'"); err != nil {
			t.Fatal(err)
		}
		refuse("second administrator demoted", handoff.successor)
		if _, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=true WHERE id='second'"); err != nil {
			t.Fatal(err)
		}
		accept()
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := audit.RecordAndCommit(ctx, tx, audit.Admin("admin", "node.revoke", audit.OutcomeSucceeded).Target("", "other").With("previous_state", "Validating")); err != nil {
			t.Fatal(err)
		}
		refuse("unrelated append", handoff.successor)
	})
}
