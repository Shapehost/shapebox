//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// Synthetic inputs exercise the approval binding only.
func fixtureInstallationPins() teardownInstallationPins {
	return teardownInstallationPins{PlanFile: [32]byte{1}, Intent: [32]byte{2}, Complete: [32]byte{3}, DataIdentity: [32]byte{4}, Enrollment: [32]byte{5}}
}

func registerSecondAdmin(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('second','second@example.test','unused',true)"); err != nil {
		t.Fatal(err)
	}
}

func testExportApprovals(t *testing.T, db *sql.DB, scope teardownReviewScope, tip teardownAssignmentAnchor) (teardownExportPins, teardownExportApprover) {
	t.Helper()
	registerSecondAdmin(t, db)
	p := teardownExportPins{Scope: scope, Tip: tip, SecondAdmin: "second"}
	var keys [2]ed25519.PrivateKey
	for i := range keys {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		p.Keys[i], keys[i] = [32]byte(pub), key
	}
	return p, func(_ context.Context, b []byte) ([2][]byte, error) {
		if db.Stats().InUse != 0 {
			t.Fatal("held issuer connection during approval")
		}
		if !bytes.HasPrefix(b, []byte(teardownExportDomain)) || bytes.Contains(b, []byte(`"Machines"`)) {
			t.Fatal("expected scoped digest statement")
		}
		return [2][]byte{ed25519.Sign(keys[0], b), ed25519.Sign(keys[1], b)}, nil
	}
}

// A final read of assignment rows alone cannot see a restored disk hold.
// An audit event may therefore exist even when no review reaches the node.
func TestTeardownAssignmentHandoffRefusal(t *testing.T) {
	for _, name := range []string{"inactive approver", "demotion during approval", "installation", "revision", "second admin", "reservation", "missing witness"} {
		t.Run(name, func(t *testing.T) {
			f, _, pool := assignmentReaderFixture(t)
			prior := machinesDatabase
			machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
			defer func() { machinesDatabase = prior }()
			checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
				authority, tip, nonces := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
				pins, approve := testExportApprovals(t, f.Owner, scope, tip)
				reader := NewStore(pool)
				sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
				events := func(want int) {
					t.Helper()
					var count int
					if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != want {
						t.Fatal("unexpected event count", count, err)
					}
				}
				source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
				if name == "inactive approver" {
					if _, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET disabled_at=now() WHERE id='second'"); err != nil {
						t.Fatal(err)
					}
					called := false
					inactive := func(context.Context, []byte) ([2][]byte, error) {
						called = true
						return [2][]byte{}, ErrUnauthorized
					}
					got, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, pins, source, sign, inactive)
					if got != nil || !errors.Is(err, ErrUnauthorized) || called {
						t.Fatal("sent statement to inactive approver", called, err)
					}
					events(0)
					return
				}
				if name == "demotion during approval" {
					called := false
					demote := func(ctx context.Context, b []byte) ([2][]byte, error) {
						called = true
						pair, err := approve(ctx, b)
						if _, e := f.Owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE id='second'"); e != nil {
							t.Fatal(e)
						}
						return pair, err
					}
					got, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, pins, source, sign, demote)
					if got != nil || !errors.Is(err, ErrUnauthorized) || !called {
						t.Fatal("expected release refusal after demotion", called, err)
					}
					events(0)
					return
				}
				if name == "revision" || name == "installation" {
					// Exercise refusal before the commit on this same unchanged history.
					bad := func(ctx context.Context, b []byte) ([2][]byte, error) {
						pair, err := approve(ctx, b)
						pair[1] = nil
						return pair, err
					}
					if got, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, pins, source, sign, bad); got != nil || err == nil {
						t.Fatal("one signature")
					}
					events(0)
					reads := 0
					changed := func(context.Context) (teardownReviewScope, error) {
						reads++
						current := scope
						if reads == 5 && name == "installation" {
							current.Installation.Enrollment[0] ^= 1
						} else if reads == 5 {
							current.Snapshot++
						}
						return current, nil
					}
					if got, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, pins, changed, sign, approve); got != nil || err == nil || reads != 5 {
						t.Fatal("changed revision after approval", reads, err)
					}
					events(0)
				}
				start := len(nonces)
				fetch := authority.Fetch
				authority.Fetch = func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
					anchor, sig, err := fetch(ctx, node, nonce)
					if name == "missing witness" && len(nonces) == start+6 {
						return teardownAssignmentAnchor{}, nil, ErrConflict
					}
					return anchor, sig, err
				}
				reads := 0
				last := func(context.Context) (teardownReviewScope, error) {
					reads++
					current := scope
					if reads == 6 {
						if pool.Stats().InUse != 0 {
							t.Fatal("held reader connection")
						}
						events(1)
						switch name {
						case "installation":
							current.Installation.DataIdentity[0] ^= 1
						case "revision":
							current.Snapshot++
						case "second admin":
							if _, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET disabled_at=now() WHERE id='second'"); err != nil {
								t.Fatal(err)
							}
						case "reservation":
							res, err := f.Owner.ExecContext(ctx, "UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", ordinary.MachineID)
							if err != nil {
								t.Fatal(err)
							}
							if n, err := res.RowsAffected(); n != 1 || err != nil {
								t.Fatal(n, err)
							}
						}
					}
					return current, nil
				}
				got, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, pins, last, sign, approve)
				want := 6
				if name == "missing witness" {
					want = 5
				}
				if got != nil || err == nil || reads != want || len(nonces)-start != want+1 {
					t.Fatal("expected post-commit refusal", reads, len(nonces)-start, err)
				}
				events(1)
				if got, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, pins, source, sign, approve); got != nil || err == nil {
					t.Fatal("accepted consumed approval head")
				}
				events(1)
			})
		})
	}
}

func TestDetachedTeardownApprovalRefusal(t *testing.T) {
	if !processInventoryBridge {
		t.Skip("detached approval processes require Unix")
	}
	for _, tc := range []struct {
		name       string
		refuseSlot int
		want       error
	}{
		{"swapped_signatures", -1, ErrUnauthorized},
		{"wrong_actor", -1, ErrConflict},
		{"wrong_inventory", -1, ErrConflict},
		{"changed_history", -1, ErrConflict},
		{"first_refusal", 0, ErrConflict},
		{"second_refusal", 1, ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, pool := assignmentReaderFixture(t)
			prior := machinesDatabase
			machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
			defer func() { machinesDatabase = prior }()
			checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
				set, _ := fixtureAssignment(scope, ordinary)
				authority, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
				var body, sig []byte
				history := set.SHA256()
				review := func(anchor teardownAssignmentAnchor) teardownAssignmentReview {
					return teardownAssignmentReview{
						inventory: teardownSignedReview{Body: body, Signature: sig},
						head:      verifiedAssignmentHead{Anchor: anchor, AssignmentsSHA256: history},
					}
				}
				pins, freeze, approve := detachedExportApprovals(t, f.Owner, pool, scope, tip, review, tc.refuseSlot)
				source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
				sign := func(_ context.Context, b []byte) ([]byte, error) {
					body = bytes.Clone(b)
					sig = ed25519.Sign(key, b)
					freeze()
					return sig, nil
				}
				calls := 0
				attempt := func(ctx context.Context, statement []byte) ([2][]byte, error) {
					calls++
					expected, err := pins.statement(review(tip))
					if err != nil || len(body) == 0 || !bytes.Equal(expected, statement) {
						t.Fatal("unexpected approval statement", err)
					}
					if tc.name == "wrong_actor" {
						changed := pins
						changed.Scope.Actor = "other"
						statement, err = changed.statement(review(tip))
						if err != nil || bytes.Equal(statement, expected) {
							t.Fatal("failed to change requester", err)
						}
					}
					if tc.name == "wrong_inventory" {
						changed := review(tip)
						changed.inventory.Body = append(bytes.Clone(body), ' ')
						statement, err = pins.statement(changed)
						if err != nil || bytes.Equal(statement, expected) {
							t.Fatal("failed to change inventory digest", err)
						}
					}
					if tc.name == "changed_history" {
						// Replace both the retained source and the offered statement
						// after signing. Recomputing the pin now would approve both.
						history = strings.Repeat("a", 64)
						statement, err = pins.statement(review(tip))
						if err != nil || bytes.Equal(statement, expected) {
							t.Fatal("failed to change assignment history", err)
						}
					}
					pair, err := approve(ctx, statement)
					if again, replayErr := approve(ctx, expected); replayErr != ErrConflict || len(again[0])+len(again[1]) != 0 {
						t.Fatal("approval pair reused")
					}
					if tc.name == "swapped_signatures" {
						if err != nil {
							t.Fatal(err)
						}
						if _, err := pins.verify(review(tip), pair); err != nil {
							t.Fatal("invalid approvals before swap", err)
						}
						pair[0], pair[1] = pair[1], pair[0]
					} else if err == nil || len(pair[0]) != 0 || len(pair[1]) != 0 {
						t.Fatal("expected approval refusal without partial signatures", err)
					}
					return pair, err
				}
				got, err := s.reviewAndReleaseTeardownAssignments(ctx, NewStore(pool), authority, pins, source, sign, attempt)
				if got != nil || !errors.Is(err, tc.want) || calls != 1 {
					t.Fatal("expected refusal after one approval attempt", calls, err)
				}
				var count int
				if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != 0 {
					t.Fatal("unexpected export event count", count, err)
				}
			})
		})
	}
}
