//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestTeardownPairedRevalidation(t *testing.T) {
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, "authorized", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, origin Command) {
		authority, tip, nonces := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		p, approve := testExportApprovals(t, f.Owner, scope, tip)
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		reader := NewStore(pool)
		signed, err := s.reviewTeardownJournal(ctx, source, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, time.Now)
		if err != nil || signed == nil {
			t.Fatal("paired review", err)
		}
		out, state, err := s.releaseTeardownPairsWithRefresh(ctx, reader, authority, p, source, *signed, approve)
		if err != nil || out == nil || state == nil {
			t.Fatal("release", err)
		}
		// Neither the signed input nor the returned bytes own the issuer's copy.
		signed.Body[0] ^= 1
		signed.Signature[0] ^= 1
		out.Body[0] ^= 1
		out.Signature[0] ^= 1
		authority.Retained = tip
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
		before := len(nonces)
		got, sig, err := state.answer(ctx, s, reader, authority, source, pk, sign, [32]byte{1})
		if err != nil || got != state.expected || got.Successor.Seq != tip.Seq+1 || signs != 1 || len(nonces) != before+4 {
			t.Fatal("answer", err)
		}
		message, err := got.Message([32]byte{1})
		if err != nil || !ed25519.Verify(public, message, sig) {
			t.Fatal("wrong signature", err)
		}
		replay, err := got.Message([32]byte{2})
		if err != nil || ed25519.Verify(public, replay, sig) {
			t.Fatal("replayed response", err)
		}
		refuse := func(name string, r pairedRevalidation, nonce, k [32]byte, want int) {
			t.Helper()
			n := signs
			got, sig, err := r.answer(ctx, s, reader, authority, source, k, sign, nonce)
			if err == nil || got != (teardownproof.PairedRevalidation{}) || sig != nil || signs != n+want {
				t.Fatal("unexpected response", name, signs-n, err)
			}
		}
		refuse("zero nonce", *state, [32]byte{}, pk, 0)
		for _, other := range [][32]byte{p.Scope.Key, p.Keys[0], p.Keys[1], state.witness, {}} {
			refuse("shared verification role", *state, [32]byte{3}, other, 0)
		}
		changed := *state
		changed.expected.Successor.Hash[0] ^= 1
		refuse("wrong successor", changed, [32]byte{4}, pk, 0)
		changed = *state
		changed.approvals[1] = nil
		refuse("missing approval", changed, [32]byte{5}, pk, 0)
		changed = *state
		changed.expected.ExpiresAt++
		refuse("extended lifetime", changed, [32]byte{6}, pk, 0)
		changed = *state
		changed.candidate.head.Anchor = tip
		refuse("unexpected assignment", changed, [32]byte{7}, pk, 0)
		witness := authority.Witness
		authority.Witness = public
		refuse("changed witness", *state, [32]byte{8}, pk, 0)
		authority.Witness = witness
		during = func() { scope.Installation.Complete[0] ^= 1 }
		refuse("completion changed during signing", *state, [32]byte{15}, pk, 1)
		scope.Installation.Complete[0] ^= 1
		during = func() { scope.Snapshot++ }
		refuse("changed scope", *state, [32]byte{9}, pk, 1)
		scope.Snapshot--
		fetch := authority.Fetch
		// The issuer pins the callback for one answer. Change the backing
		// witness availability while preserving that callback identity.
		authority.Fetch = func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			return fetch(ctx, node, nonce)
		}
		initialFetch := fetch
		during = func() {
			fetch = func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error) {
				return teardownAssignmentAnchor{}, nil, ErrConflict
			}
		}
		refuse("witness disappeared", *state, [32]byte{10}, pk, 1)
		authority.Fetch = initialFetch
		change := func(q string, args ...any) {
			t.Helper()
			res, err := f.Owner.ExecContext(ctx, q, args...)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		during = func() { change("UPDATE auth_users SET platform_admin=false WHERE id='second'") }
		refuse("demotion during signing", *state, [32]byte{11}, pk, 1)
		refuse("demoted", *state, [32]byte{12}, pk, 0)
		change("UPDATE auth_users SET platform_admin=true WHERE id='second'")
		during = func() {
			change("UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", origin.MachineID)
		}
		refuse("reservation during signing", *state, [32]byte{13}, pk, 1)
		refuse("reservation restored", *state, [32]byte{14}, pk, 0)
		var count int
		if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != 1 {
			t.Fatal("unexpected audit count", count, err)
		}
	})
}
