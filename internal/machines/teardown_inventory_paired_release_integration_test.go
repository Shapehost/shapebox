//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestTeardownPairedRelease(t *testing.T) {
	for _, name := range []string{"exact", "missing witness", "stale witness", "demotion", "reservation", "installation", "revision", "extra append"} {
		t.Run(name, func(t *testing.T) {
			f, _, pool := assignmentReaderFixture(t)
			prior := machinesDatabase
			machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
			defer func() { machinesDatabase = prior }()
			checkMixedSnapshotOwners(t, "authorized", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, source Command) {
				reader := NewStore(pool)
				current := func(context.Context) (teardownReviewScope, error) { return scope, nil }
				signed, err := s.reviewTeardownJournal(ctx, current, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, time.Now)
				if err != nil || signed == nil {
					t.Fatal("paired review", err)
				}
				authority, tip, nonces := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
				p, approve := testExportApprovals(t, f.Owner, scope, tip)
				events := func(want int) {
					t.Helper()
					var n int
					if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&n); err != nil || n != want {
						t.Fatal("event count", n, err)
					}
				}
				change := func(query string, args ...any) {
					t.Helper()
					result, err := f.Owner.ExecContext(ctx, query, args...)
					if err != nil {
						t.Fatal(err)
					}
					if n, err := result.RowsAffected(); err != nil || n != 1 {
						t.Fatal("mutation", n, err)
					}
				}
				if name == "exact" {
					never := func(context.Context, []byte) ([2][]byte, error) {
						t.Fatal("unexpected approval request")
						return [2][]byte{}, ErrConflict
					}
					change("UPDATE auth_users SET disabled_at=now() WHERE id='second'")
					if got, err := s.releaseTeardownPairs(ctx, reader, authority, p, current, *signed, never); got != nil || err == nil {
						t.Fatal("inactive approver")
					}
					change("UPDATE auth_users SET disabled_at=NULL WHERE id='second'")
					bad := p
					bad.Keys[1] = [32]byte(authority.Witness)
					if got, err := s.releaseTeardownPairs(ctx, reader, authority, bad, current, *signed, never); got != nil || err == nil {
						t.Fatal("shared witness")
					}
					invalid := authority
					invalid.Retained.Hash[0] ^= 1
					if got, err := s.releaseTeardownPairs(ctx, reader, invalid, p, current, *signed, never); got != nil || err == nil {
						t.Fatal("changed retained prefix")
					}
					partial := func(ctx context.Context, b []byte) ([2][]byte, error) {
						sigs, err := approve(ctx, b)
						sigs[1] = nil
						return sigs, err
					}
					if got, err := s.releaseTeardownPairs(ctx, reader, authority, p, current, *signed, partial); got != nil || err == nil {
						t.Fatal("missing second approval")
					}
					demote := func(ctx context.Context, b []byte) ([2][]byte, error) {
						sigs, err := approve(ctx, b)
						change("UPDATE auth_users SET platform_admin=false WHERE id='second'")
						return sigs, err
					}
					if got, err := s.releaseTeardownPairs(ctx, reader, authority, p, current, *signed, demote); got != nil || err == nil {
						t.Fatal("demoted during approval")
					}
					change("UPDATE auth_users SET platform_admin=true WHERE id='second'")
					events(0)
				}
				start := len(nonces)
				fetch := authority.Fetch
				if name == "stale witness" {
					pub, priv, err := ed25519.GenerateKey(nil)
					if err != nil {
						t.Fatal(err)
					}
					authority.Witness = pub
					// A valid witness signature over the predecessor is still stale.
					authority.Fetch = func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
						if _, _, err := fetch(ctx, node, nonce); err != nil {
							return teardownAssignmentAnchor{}, nil, err
						}
						body, err := json.Marshal(tip)
						return tip, ed25519.Sign(priv, append(append([]byte(assignmentHeadDomain), nonce[:]...), body...)), err
					}
				} else if name == "missing witness" {
					authority.Fetch = func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
						a, sig, err := fetch(ctx, node, nonce)
						if len(nonces) == start+5 {
							return teardownAssignmentAnchor{}, nil, ErrConflict
						}
						return a, sig, err
					}
				}
				refreshes := 0
				refresh := func(context.Context) (teardownReviewScope, error) {
					if pool.Stats().InUse != 0 || f.Owner.Stats().InUse != 0 {
						t.Fatal("held SQL connection during refresh")
					}
					refreshes++
					out := scope
					if refreshes == 4 {
						events(1)
						switch name {
						case "demotion":
							change("UPDATE auth_users SET platform_admin=false WHERE id='second'")
						case "reservation":
							change("UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", source.MachineID)
						case "installation":
							out.Installation.DataIdentity[0] ^= 1
						case "revision":
							out.Snapshot++
						case "extra append":
							tx, err := f.Owner.BeginTx(ctx, nil)
							if err != nil {
								t.Fatal(err)
							}
							defer tx.Rollback()
							if err := audit.RecordAndCommit(ctx, tx, audit.Admin("admin", "node.revoke", audit.OutcomeSucceeded).Target("", "other").With("previous_state", "Validating")); err != nil {
								t.Fatal(err)
							}
						}
					}
					return out, nil
				}
				got, state, err := s.releaseTeardownPairsWithRefresh(ctx, reader, authority, p, refresh, *signed, approve)
				if name == "exact" {
					if err != nil || got == nil || state == nil || !bytes.Equal(got.Body, signed.Body) || !bytes.Equal(got.Signature, signed.Signature) {
						t.Fatal("exact release", err)
					}
				} else if got != nil || state != nil || err == nil {
					t.Fatal("unexpected release")
				}
				wantReads, wantNonces := 4, 5
				if name == "missing witness" || name == "stale witness" {
					wantReads = 3
				}
				if name == "stale witness" {
					wantNonces = 4
				}
				if refreshes != wantReads || len(nonces)-start != wantNonces {
					t.Fatal("unexpected review path", refreshes, len(nonces)-start, err)
				}
				events(1)
				if out, err := s.releaseTeardownPairs(ctx, reader, authority, p, current, *signed, approve); out != nil || err == nil {
					t.Fatal("replayed export")
				}
				events(1)
			})
		})
	}
}

func TestTeardownPairedReleaseClock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		now  int64
		want bool
	}{{99, false}, {100, true}, {199, true}, {200, false}, {201, false}} {
		if got := teardownExportLive(ctx, 100, 200, tc.now); got != tc.want {
			t.Fatalf("valid at %d = %t", tc.now, got)
		}
	}
	cancel()
	if teardownExportLive(ctx, 100, 200, 150) {
		t.Fatal("canceled caller accepted")
	}
}
