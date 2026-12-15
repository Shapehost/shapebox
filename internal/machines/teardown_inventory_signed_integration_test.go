//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestTeardownSignedReview(t *testing.T) {
	s, db, ctx, cert, c, _ := teardownStoreFixture(t)
	prior := observeTeardownStop(t, ctx, s, db, cert, c)
	d, _, err := s.Delete(ctx, "operator", execProject, c.MachineID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	receipt := deleteReceipt(c, d, prior)
	if _, _, err = s.CompleteDelete(ctx, cert, receipt); err != nil {
		t.Fatal(err)
	}
	maintenance := func(on bool) {
		t.Helper()
		if _, err := db.ExecContext(ctx, "UPDATE node_capacities SET maintenance=$1 WHERE node_id=$2", on, c.NodeID); err != nil {
			t.Fatal(err)
		}
	}
	maintenance(true)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.reviewTeardownJournal(delayedReleaseContext{ctx}, func(context.Context) (teardownReviewScope, error) {
		t.Fatal("late source called")
		return teardownReviewScope{}, nil
	}, func(context.Context, []byte) ([]byte, error) { t.Fatal("late signer called"); return nil, nil }, time.Now); got != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired review", err)
	}
	// Keep temporary relations and search_path changes on the same backend.
	db.SetMaxOpenConns(1)
	schema := teardownFixtureSchema(ctx, s)
	start := time.Now().UTC()
	for _, variant := range []string{"valid", "missing schema", "wrong schema", "changed schema pin", "changed session", "hidden disabled admin", "missing hold relation", "view for checkpoint", "changed qualification", "missing qualification", "other qualification", "nonadmin", "empty challenge", "signature", "scope changed", "refresh failure", "rollback", "expired", "canceled", "lost cordon",
		"uncordoned during refresh", "disabled during refresh", "hold during refresh",
		"other signer", "short signature", "changed key", "changed plan", "changed node", "changed actor", "changed challenge", "changed generation", "clock canceled", "expired before sign", "rollback after signing", "zero key", "invalid generation pin", "invalid plan pin", "zero revision"} {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			scope := teardownReviewScope{Schema: schema, QualificationChallengeID: teardownFixtureQualificationID, Actor: "admin", NodeID: c.NodeID, GenerationSHA256: c.NodeGeneration, InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 1, Key: [32]byte(pub)}
			switch variant {
			case "missing schema":
				scope.Schema = ""
			case "wrong schema":
				scope.Schema += "_other"
			case "hidden disabled admin":
				if _, err := db.ExecContext(ctx, "CREATE TEMP TABLE auth_users AS SELECT * FROM auth_users"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := db.Exec("DROP TABLE pg_temp.auth_users"); err != nil {
						t.Error(err)
					}
				})
				if _, err := db.ExecContext(ctx, "UPDATE "+schema+".auth_users SET disabled_at=now() WHERE id='admin'"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := db.Exec("UPDATE " + schema + ".auth_users SET disabled_at=NULL WHERE id='admin'"); err != nil {
						t.Error(err)
					}
				})
			case "nonadmin":
				scope.Actor = "operator"
			case "missing qualification":
				scope.QualificationChallengeID = ""
			case "other qualification":
				scope.QualificationChallengeID = strings.Repeat("3", 32)
			case "empty challenge":
				scope.Challenge = ""
			case "zero key":
				scope.Key = [32]byte{}
			case "invalid generation pin":
				scope.GenerationSHA256 = "bad"
			case "invalid plan pin":
				scope.InstallPlanSHA256 = "bad"
			case "zero revision":
				scope.Snapshot = 0
			}
			calls := 0
			source := func(reviewCtx context.Context) (teardownReviewScope, error) {
				if end, ok := reviewCtx.Deadline(); !ok || time.Until(end) > 5*time.Minute {
					t.Fatal("missing review limit")
				}
				if calls > 0 && (variant == "expired" || variant == "rollback" || variant == "rollback after signing") {
					t.Fatal("refreshed an invalid review")
				}
				calls++
				if calls == 2 {
					switch variant {
					case "changed session":
						if _, err := db.ExecContext(ctx, "SET search_path=pg_catalog"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.Exec("SET search_path=" + schema); err != nil {
								t.Error(err)
							}
						})
					case "missing hold relation":
						if _, err := db.ExecContext(ctx, "ALTER TABLE snapshot_publication_reservations RENAME TO saved_reservations"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.Exec("ALTER TABLE saved_reservations RENAME TO snapshot_publication_reservations"); err != nil {
								t.Error(err)
							}
						})
						if _, err := db.ExecContext(ctx, "CREATE TEMP TABLE snapshot_publication_reservations (LIKE saved_reservations)"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.Exec("DROP TABLE pg_temp.snapshot_publication_reservations"); err != nil {
								t.Error(err)
							}
						})
					case "view for checkpoint":
						if _, err := db.ExecContext(ctx, "ALTER TABLE checkpoint_ordinary_resume_cleanups RENAME TO saved_cleanup"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.Exec("ALTER TABLE saved_cleanup RENAME TO checkpoint_ordinary_resume_cleanups"); err != nil {
								t.Error(err)
							}
						})
						if _, err := db.ExecContext(ctx, "CREATE VIEW checkpoint_ordinary_resume_cleanups AS SELECT * FROM saved_cleanup"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.Exec("DROP VIEW checkpoint_ordinary_resume_cleanups"); err != nil {
								t.Error(err)
							}
						})
					case "uncordoned during refresh":
						maintenance(false)
						t.Cleanup(func() { maintenance(true) })
					case "disabled during refresh":
						if _, err := db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=now() WHERE id='admin'"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.ExecContext(context.Background(), "UPDATE auth_users SET disabled_at=NULL WHERE id='admin'"); err != nil {
								t.Error(err)
							}
						})
					case "hold during refresh":
						var released time.Time
						if err := db.QueryRowContext(ctx, "SELECT released_at FROM machine_reservations WHERE machine_id=$1", c.MachineID).Scan(&released); err != nil {
							t.Fatal(err)
						}
						if _, err := db.ExecContext(ctx, "UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", c.MachineID); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := db.ExecContext(context.Background(), "UPDATE machine_reservations SET released_at=$1 WHERE machine_id=$2", released, c.MachineID); err != nil {
								t.Error(err)
							}
						})
					}
				}
				if calls > 1 && variant == "refresh failure" {
					return teardownReviewScope{}, ErrUnauthorized
				}
				return scope, nil
			}
			now := start
			signed := false
			sign := func(_ context.Context, b []byte) ([]byte, error) {
				signed = true
				switch variant {
				case "other signer":
					_, other, err := ed25519.GenerateKey(nil)
					if err != nil {
						t.Fatal(err)
					}
					return ed25519.Sign(other, b), nil
				case "short signature":
					return ed25519.Sign(key, b)[:63], nil
				case "changed schema pin":
					scope.Schema += "_other"
				case "changed key":
					scope.Key[0] ^= 1
				case "changed plan":
					scope.InstallPlanSHA256 = strings.Repeat("c", 64)
				case "changed actor":
					scope.Actor = "other"
				case "changed node":
					scope.NodeID = "other"
				case "changed challenge":
					scope.Challenge = strings.Repeat("c", 64)
				case "changed qualification":
					scope.QualificationChallengeID = strings.Repeat("4", 32)
				case "changed generation":
					scope.GenerationSHA256 = strings.Repeat("d", 64)
				case "signature":
					b[0] ^= 1
				case "scope changed":
					scope.Snapshot++
				case "rollback":
					now = start.Add(-time.Nanosecond)
				case "expired":
					now = start.Add(5 * time.Minute)
				case "lost cordon":
					maintenance(false)
					t.Cleanup(func() { maintenance(true) })
				case "canceled":
					cancel()
				}
				return ed25519.Sign(key, b), nil
			}
			ticks := 0
			_, head := fixtureAssignment(scope, c)
			review, err := s.reviewTeardownInventory(ctx, source, sign, func() time.Time {
				ticks++
				if variant == "clock canceled" && calls == 2 {
					cancel()
				}
				if variant == "rollback after signing" && ticks == 2 {
					return start.Add(time.Second)
				}
				if variant == "expired before sign" && ticks > 1 {
					return start.Add(5 * time.Minute)
				}
				return now
			}, &head)
			if variant != "valid" {
				if err == nil || review != nil {
					t.Fatal("released invalid review")
				}
				switch variant {
				case "missing schema", "wrong schema", "hidden disabled admin", "nonadmin", "missing qualification", "other qualification", "empty challenge", "expired before sign", "zero key", "invalid generation pin", "invalid plan pin", "zero revision":
					if signed {
						t.Fatal("signer saw unapproved claims")
					}
				case "disabled during refresh":
					if !errors.Is(err, ErrUnauthorized) {
						t.Fatal(err)
					}
				case "uncordoned during refresh", "hold during refresh":
					if !errors.Is(err, ErrConflict) {
						t.Fatal(err)
					}
				}
				if (variant == "nonadmin" || variant == "hidden disabled admin") && !errors.Is(err, ErrUnauthorized) {
					t.Fatal(err)
				}
				return
			}
			if err != nil || calls != 2 || !ed25519.Verify(pub, review.Body, review.Signature) {
				t.Fatal("unverified review", err)
			}
			var claims teardownproof.Claims
			if json.Unmarshal(review.Body, &claims) != nil || claims.Kind != teardownproof.Kind || claims.QualificationChallengeID != scope.QualificationChallengeID || !commandHash.MatchString(claims.QualificationReceiptSHA256) || claims.Actor != scope.Actor || claims.Snapshot != scope.Snapshot || claims.Challenge != scope.Challenge || claims.ExpiresAt-claims.IssuedAt != 300 || claims.Generation.SHA256() != scope.GenerationSHA256 || len(claims.Machines) != 1 || claims.Paired != nil {
				t.Fatal("invalid review scope")
			}
			m := claims.Machines[0]
			if m.NodeID != c.NodeID || m.InstallPlanSHA256 != scope.InstallPlanSHA256 || !m.Deleted || !m.ReservationReleased || m.Evidence.Owner.MachineID != c.MachineID || m.Evidence.StopSHA256 != checkpointDeletedDigest(prior.Status) || m.Evidence.DeleteSHA256 != checkpointDeletedDigest(receipt) {
				t.Fatal("invalid signed machine proof")
			}
		})
	}
}

// Exercise the exact signed encoding and the paired index used by the node.
// The expected terminal claims and snapshot proofs come from an earlier read.
func checkSignedPairedReview(t *testing.T, s *Store, ctx context.Context, node, qualificationID string, want *teardownInventoryEvidence) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := teardownReviewScope{Schema: teardownFixtureSchema(ctx, s), QualificationChallengeID: qualificationID, Actor: "admin", NodeID: node, GenerationSHA256: want.Generation.SHA256(), InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 42, Key: [32]byte(pub)}
	var signature, original, originalSig []byte
	review, err := s.reviewTeardownJournal(ctx, func(context.Context) (teardownReviewScope, error) {
		// Simulate a signer reusing its output buffer during refresh.
		clear(signature)
		return scope, nil
	}, func(_ context.Context, b []byte) ([]byte, error) {
		signature = ed25519.Sign(key, b)
		original, originalSig = bytes.Clone(b), bytes.Clone(signature)
		clear(b)
		return signature, nil
	}, time.Now)
	if err != nil || review == nil || !bytes.Equal(original, review.Body) || !bytes.Equal(originalSig, review.Signature) || !ed25519.Verify(pub, review.Body, review.Signature) {
		t.Fatal("invalid signed pair", err)
	}
	var claims teardownproof.Claims
	if json.Unmarshal(review.Body, &claims) != nil || claims.QualificationChallengeID != qualificationID || claims.QualificationReceiptSHA256 != want.QualificationReceiptSHA256 || claims.Paired == nil || len(claims.Machines) != len(want.Owners) {
		t.Fatal("missing paired history")
	}
	raw, err := json.Marshal(claims)
	if err != nil || !bytes.Equal(raw, review.Body) {
		t.Fatal("noncanonical paired export")
	}
	owners := make([]hostruntime.RecoveryOwnerClaim, len(want.Owners))
	for i, e := range want.Owners {
		if claims.Machines[i].Evidence != e {
			t.Fatal("signed terminal differs from independently read evidence")
		}
		owners[i] = e.Owner
	}
	snapshots, restores, ok := claims.Paired.Index(owners)
	if !ok || len(snapshots) != len(want.Paired.Snapshots) || len(restores) != len(want.Paired.Restores) {
		t.Fatal("signed pair incompatible with node comparison")
	}
	for _, pair := range want.Paired.Snapshots {
		if snapshots[pair.Binding.SnapshotID] != pair {
			t.Fatal("signed capture changed")
		}
	}
	for _, restore := range want.Paired.Restores {
		if restores[restore.OperationID] != restore {
			t.Fatal("signed restore changed")
		}
	}
}
