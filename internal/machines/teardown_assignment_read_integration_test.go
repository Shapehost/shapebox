//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/migrations"
)

func assignmentReaderFixture(t *testing.T) (rolesplittest.Fixture, string, *sql.DB) {
	t.Helper()
	f, role, pool, _ := assignmentReaderLogin(t)
	return f, role, pool
}

func assignmentReaderLogin(t *testing.T) (rolesplittest.Fixture, string, *sql.DB, string) {
	t.Helper()
	// A separate login with no grants in the installation. Register its
	// cleanup first so the installation database drops before this role.
	login := rolesplittest.New(t)
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}

	exec := func(q string) {
		t.Helper()
		if _, err := f.Owner.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	role := login.RuntimeRole
	exec("GRANT USAGE ON SCHEMA " + f.Schema + " TO " + role)
	exec("GRANT SELECT ON audit_events, audit_chain_head, outbox_events, machine_deletions TO " + role)
	exec("GRANT SELECT (id, platform_admin, disabled_at) ON auth_users TO " + role)
	exec("GRANT SELECT (node_id, maintenance, drain_only) ON node_capacities TO " + role)
	cfg := login.RuntimeConfig()
	cfg.Database = f.Database
	cfg.RuntimeParams["search_path"] = f.Schema
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { pool.Close() })
	pool.SetMaxOpenConns(1)
	return f, role, pool, login.RuntimeURL
}

func restartedAssignmentFixture(t *testing.T) (*Store, Command, Command, Deletion) {
	t.Helper()
	s, db, ctx, cert, first, _ := teardownStoreFixture(t)
	stop, _, err := s.Stop(ctx, "operator", execProject, first.MachineID, "stop")
	if err != nil {
		t.Fatal(err)
	}
	stopped := observeTeardownStop(t, ctx, s, db, cert, first)
	if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: stopped.Status}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Start(ctx, "operator", execProject, first.MachineID, "restart"); err != nil {
		t.Fatal(err)
	}
	head, err := s.NextCommand(ctx, cert)
	if err != nil || head == nil || head.PreviousOperationID != first.OperationID {
		t.Fatal("restart", err)
	}
	if _, err := s.AckCommand(ctx, cert, head.OperationID, head.SHA256()); err != nil {
		t.Fatal(err)
	}
	prior := runtimeReport(*head, "stopped", true)
	if _, _, err := s.ObserveRuntime(ctx, cert, prior); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.Delete(ctx, "operator", execProject, first.MachineID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeDelete(ctx, cert, head.OperationID, head.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteDelete(ctx, cert, deleteReceipt(*head, d, prior)); err != nil {
		t.Fatal(err)
	}
	return s, first, *head, d
}

func TestTeardownAssignmentRead(t *testing.T) {
	f, role, pool := assignmentReaderFixture(t)
	ctx := t.Context()
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, ctx }
	defer func() { machinesDatabase = superuserMachinesDatabase }()
	s, first, head, d := restartedAssignmentFixture(t)
	db := f.Owner
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'")
	// Only this fixture copies the old point and current tip from SQL.
	// Freeze both before any mutation or challenge.
	pin := teardownAssignmentAnchor{NodeID: first.NodeID, GenerationSHA256: first.NodeGeneration, InstallPlanSHA256: strings.Repeat("a", 64)}
	tip := pin
	var older, latest []byte
	if err := db.QueryRowContext(ctx, `SELECT seq,row_hash FROM audit_events WHERE seq=1`).Scan(&pin.Seq, &older); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT seq,row_hash FROM audit_chain_head`).Scan(&tip.Seq, &latest); err != nil {
		t.Fatal(err)
	}
	pin.Hash, tip.Hash = [32]byte(older), [32]byte(latest)
	set := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: first.NodeID, InstallPlanSHA256: pin.InstallPlanSHA256,
		GenerationSHA256: first.NodeGeneration, Owners: []teardownproof.Assignment{{OwnerOperationID: first.OperationID, ProjectID: execProject,
			MachineID: first.MachineID, HeadOperationID: head.OperationID, CommandSHA256: head.SHA256()}}}
	expected := verifiedAssignmentHead{Anchor: tip, AssignmentsSHA256: set.SHA256()}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	reader := NewStore(pool)
	// Switching to an identical installation must fail even though all
	// history, preimages, administrative status and hashes would still match.
	exec("CREATE SCHEMA mirror")
	exec("GRANT USAGE ON SCHEMA mirror TO " + role)
	for _, table := range []string{"auth_users", "node_capacities", "outbox_events", "machine_deletions", "audit_events", "audit_chain_head"} {
		exec("CREATE TABLE mirror." + table + " AS TABLE " + table)
		exec("GRANT SELECT ON mirror." + table + " TO " + role)
	}
	for _, name := range []string{"valid", "writer", "expired", "wrong schema", "schema drift", "policy", "no admin grants", "no capacity grants", "wrong pin", "wrong witness tip", "operator", "uncordon", "disabled",
		"missing command", "altered command", "oversize", "altered delete", "oversized delete",
		"revoke during refresh", "uncordon during refresh", "changed preimage during refresh", "canceled", "append during final review"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			store, actor, schema := reader, "admin", f.Schema
			a := teardownAssignmentAuthority{Retained: pin, Witness: pub}
			calls := 0
			disable := func() {
				exec("UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'")
				t.Cleanup(func() { exec("UPDATE auth_users SET disabled_at=NULL WHERE id='admin'") })
			}
			uncordon := func(t *testing.T) {
				exec("UPDATE node_capacities SET maintenance=false WHERE node_id='node-a'")
				t.Cleanup(func() { exec("UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'") })
			}
			change := func(t *testing.T, data string) {
				var original string
				if err := db.QueryRowContext(ctx, "SELECT payload::text FROM outbox_events WHERE operation_id=$1 AND operation_revision=0", first.OperationID).Scan(&original); err != nil {
					t.Fatal(err)
				}
				set := func(raw string) {
					exec("UPDATE outbox_events SET payload=$1 WHERE operation_id=$2 AND operation_revision=0", raw, first.OperationID)
				}
				set(data)
				t.Cleanup(func() { set(original) })
			}
			a.Fetch = func(c context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
				calls++
				if node != first.NodeID || pool.Stats().InUse != 0 {
					t.Fatal("witness called under database transaction or for another node")
				}
				h := tip
				if name == "wrong witness tip" {
					h.Hash[0] ^= 1
				}
				if calls == 2 {
					switch name {
					case "schema drift":
						if _, err := pool.ExecContext(c, "SET search_path=mirror"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := pool.Exec("SET search_path=" + f.Schema); err != nil {
								t.Error(err)
							}
						})
					case "revoke during refresh":
						disable()
					case "uncordon during refresh":
						uncordon(t)
					case "changed preimage during refresh":
						change(t, "{}")
					case "canceled":
						cancel()
					}
				}
				body, err := json.Marshal(h)
				msg := append([]byte(assignmentHeadDomain), nonce[:]...)
				return h, ed25519.Sign(key, append(msg, body...)), err
			}
			if name == "valid" || name == "append during final review" {
				signer, secret, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				variants := []string{"composed", "zero witness", "shared key", "plan drift", "revision changed", "unavailable refresh", "assignment changed", "preimage changed during last scope read", "lost cordon", "writer role", "witness changed"}
				if name != "valid" {
					variants = []string{name}
				}
				for _, variant := range variants {
					t.Run(variant, func(t *testing.T) {
						calls = 0
						assignments := a
						scope := teardownReviewScope{Schema: schema, Actor: actor, NodeID: pin.NodeID, GenerationSHA256: pin.GenerationSHA256, InstallPlanSHA256: pin.InstallPlanSHA256, QualificationChallengeID: teardownFixtureQualificationID, Challenge: strings.Repeat("b", 64), Snapshot: 1, Key: [32]byte(signer)}
						auditReader := reader
						switch variant {
						case "zero witness":
							assignments.Witness = make([]byte, ed25519.PublicKeySize)
						case "shared key":
							scope.Key = [32]byte(pub)
						case "plan drift":
							scope.InstallPlanSHA256 = strings.Repeat("d", 64)
						case "writer role":
							auditReader = s
						}
						reads, signs := 0, 0
						source := func(context.Context) (teardownReviewScope, error) {
							reads++
							if reads == 4 && variant == "append during final review" {
								tx, err := db.BeginTx(ctx, nil)
								if err != nil {
									t.Fatal(err)
								}
								event := audit.Admin(actor, "node.revoke", audit.OutcomeSucceeded).Target("", "unrelated").Reason(audit.RevokeCompromised).With("previous_state", "Validating")
								if err = audit.RecordAndCommit(ctx, tx, event); err != nil {
									t.Fatal(err)
								}
							}
							if reads == 4 && variant == "preimage changed during last scope read" {
								change(t, "{}")
							}
							if reads == 4 && variant == "revision changed" {
								scope.Snapshot++
							}
							if reads == 3 && variant == "unavailable refresh" {
								return scope, ErrConflict
							}
							return scope, nil
						}
						sign := func(_ context.Context, b []byte) ([]byte, error) {
							signs++
							switch variant {
							case "assignment changed":
								change(t, "{}")
							case "lost cordon":
								uncordon(t)
							case "witness changed":
								tip.Hash[0] ^= 1
								t.Cleanup(func() { tip.Hash[0] ^= 1 })
							}
							return ed25519.Sign(secret, b), nil
						}
						got, err := s.reviewTeardownWithAssignments(ctx, auditReader, assignments, source, sign, time.Now)
						if variant == "composed" {
							if err != nil || got == nil || got.head != expected || calls != 4 || reads != 4 || signs != 1 || !ed25519.Verify(signer, got.inventory.Body, got.inventory.Signature) {
								t.Fatal("combined review", err, calls, reads, signs)
							}
						} else if got != nil || err == nil {
							t.Fatal("disclosed incomplete result")
						}
						if (variant == "zero witness" || variant == "shared key" || variant == "plan drift" || variant == "writer role") && (calls != 0 || signs != 0) {
							t.Fatal("used invalid authority")
						}
						if (variant == "append during final review" || variant == "assignment changed" || variant == "lost cordon" || variant == "witness changed") && signs != 1 {
							t.Fatal("did not reach signing")
						}
					})
				}
				if name != "valid" {
					return
				}
				calls = 0
			}
			wantCalls := 0
			switch name {
			case "expired":
				ctx = delayedAssignmentTimer{ctx, time.Unix(1, 0)}
			case "wrong schema":
				schema = "public"
			case "no admin grants":
				exec("REVOKE SELECT (platform_admin) ON auth_users FROM " + role)
				t.Cleanup(func() { exec("GRANT SELECT (platform_admin) ON auth_users TO " + role) })
			case "no capacity grants":
				exec("REVOKE SELECT (maintenance) ON node_capacities FROM " + role)
				t.Cleanup(func() { exec("GRANT SELECT (maintenance) ON node_capacities TO " + role) })
			case "policy":
				exec("ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY")
				t.Cleanup(func() { exec("ALTER TABLE outbox_events DISABLE ROW LEVEL SECURITY") })
				exec("CREATE POLICY visible ON outbox_events FOR SELECT USING (true)")
				t.Cleanup(func() { exec("DROP POLICY visible ON outbox_events") })
			case "writer":
				store = s
			case "operator":
				actor = "operator"
			case "wrong pin":
				a.Retained.Hash[0] ^= 1
			case "uncordon":
				uncordon(t)
			case "disabled":
				disable()
			case "missing command":
				exec("UPDATE outbox_events SET event_type='operation.transitioned',operation_revision=99 WHERE operation_id=$1 AND operation_revision=0", first.OperationID)
				t.Cleanup(func() {
					exec("UPDATE outbox_events SET event_type='operation.requested',operation_revision=0 WHERE operation_id=$1 AND operation_revision=99", first.OperationID)
				})
			case "altered delete", "oversized delete":
				// Model corrupt restored data in the isolated owner fixture.
				// A normal update would correctly hit the immutability trigger.
				exec("ALTER TABLE machine_deletions DISABLE TRIGGER machine_deletion_history")
				t.Cleanup(func() { exec("ALTER TABLE machine_deletions ENABLE TRIGGER machine_deletion_history") })
				var original string
				if err := db.QueryRowContext(ctx, "SELECT runtime_receipt::text FROM machine_deletions WHERE operation_id=$1", d.OperationID).Scan(&original); err != nil {
					t.Fatal(err)
				}
				set := func(raw string) {
					exec("UPDATE machine_deletions SET runtime_receipt=$1 WHERE operation_id=$2", raw, d.OperationID)
				}
				if name == "altered delete" {
					set("{}")
					wantCalls = 1
				} else {
					set(`{"extra":"` + strings.Repeat("a", 65536) + `"}`)
				}
				t.Cleanup(func() { set(original) })
			case "oversize":
				change(t, `{"extra":"`+strings.Repeat("a", 65536)+`"}`)
			case "altered command":
				change(t, "{}")
				wantCalls = 1
			case "wrong witness tip":
				wantCalls = 1
			default:
				wantCalls = 2
			}
			got, err := store.readTeardownAssignments(ctx, actor, schema, a)
			if calls != wantCalls {
				t.Fatalf("got %d calls want %d, err %v", calls, wantCalls, err)
			}
			if name == "valid" {
				if err != nil || got != expected {
					t.Fatal("valid snapshot", err)
				}
			} else if err == nil || got != (verifiedAssignmentHead{}) || name == "writer" && !errors.Is(err, audit.ErrWriterRole) {
				t.Fatal("wanted refusal without evidence", err)
			}
		})
	}
}
