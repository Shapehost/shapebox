//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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
		// Model an issuer restart with only the retained input and the
		// trusted pins. A fresh Store has no signer or release callback.
		s, reader = NewStore(f.Owner), NewStore(pool)
		restore := func(saved pairedRevalidation) (*pairedRevalidation, error) {
			return s.recoverPairedRevalidation(ctx, reader, authority, source, saved.pins, saved.witness,
				saved.expected, saved.candidate.inventory, saved.approvals)
		}
		rejectRecovery := func(name string, saved pairedRevalidation) {
			t.Helper()
			if recovered, err := restore(saved); err == nil || recovered != nil {
				t.Fatal("unexpected issuer recovery", name, err)
			}
		}
		bad := *state
		bad.pins.Scope.Installation.DataIdentity[0] ^= 1
		rejectRecovery("different installation", bad)
		bad = *state
		bad.pins.Keys[1] = pk
		rejectRecovery("different approver", bad)
		bad = *state
		bad.witness = pk
		rejectRecovery("changed witness", bad)
		bad = *state
		bad.expected.Successor.Hash[0] ^= 1
		rejectRecovery("changed successor", bad)
		bad = *state
		bad.candidate.inventory.Signature = make([]byte, ed25519.SignatureSize)
		rejectRecovery("changed inventory signature", bad)
		for i := range state.approvals {
			bad = *state
			bad.approvals[i] = nil
			rejectRecovery("missing approval", bad)
			bad.approvals[i] = state.approvals[1-i]
			rejectRecovery("duplicated approval", bad)
		}
		scope.Installation.DataIdentity[0] ^= 1
		rejectRecovery("current DATA changed", *state)
		scope.Installation.DataIdentity[0] ^= 1
		before = len(nonces)
		recovered, err := restore(*state)
		if err != nil || recovered == nil || len(nonces) != before+2 {
			t.Fatal("recover from witnessed review", err)
		}
		// Discard the original material before challenging the new issuer.
		state.candidate.inventory.Body[0] ^= 1
		state.candidate.inventory.Signature[0] ^= 1
		for i := range state.approvals {
			state.approvals[i][0] ^= 1
		}
		state = recovered
		before = len(nonces)
		got, sig, err = state.answer(ctx, s, reader, authority, source, pk, sign, [32]byte{2})
		if err != nil || got != state.expected || !ed25519.Verify(public, replay, sig) || signs != 2 || len(nonces) != before+4 {
			t.Fatal("fresh revalidation after recovery", err)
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
		rejectRecovery("demoted", *state)
		change("UPDATE auth_users SET platform_admin=true WHERE id='second'")
		// Keep the recovered export, plan, custody and platform roles fixed.
		// Disable only the account during the last custody read on each side
		// of signing. Neither a cached approval nor issuer restart may help.
		installation := scope.Installation
		plan := teardownproof.PairedPlan{
			Plan: sha256.Sum256([]byte("plan")), Request: sha256.Sum256([]byte("request")), Graph: sha256.Sum256([]byte("graph")),
			Signature: sha256.Sum256(state.candidate.inventory.Signature), ResponseKey: pk, PlanFile: installation.PlanFile,
			Intent: installation.Intent, Complete: installation.Complete, DataIdentity: installation.DataIdentity,
		}
		commitment, err := state.expected.PlanCommitment(plan)
		if err != nil {
			t.Fatal(err)
		}
		for i, tc := range []struct {
			name, admin      string
			read, signatures int
		}{
			{"requester_disabled_before_sign", p.Scope.Actor, 2, 0},
			{"requester_disabled_before_reply", p.Scope.Actor, 4, 1},
			{"second_disabled_before_sign", p.SecondAdmin, 2, 0},
			{"second_disabled_before_reply", p.SecondAdmin, 4, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reads, signatures := 0, 0
				set := func(q string) {
					t.Helper()
					result, err := f.Owner.ExecContext(ctx, q, tc.admin)
					if err != nil {
						t.Fatal(err)
					}
					if n, err := result.RowsAffected(); err != nil || n != 1 {
						t.Fatal("expected one administrator account transition", n, err)
					}
				}
				custody := func(context.Context) ([32]byte, error) {
					reads++
					if reads == tc.read {
						set("UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1 AND platform_admin AND disabled_at IS NULL")
						t.Cleanup(func() {
							if _, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET disabled_at=NULL WHERE id=$1 AND disabled_at IS NOT NULL", tc.admin); err != nil {
								t.Error(err)
							}
						})
					}
					return commitment, nil
				}
				signer := func(_ context.Context, b []byte) ([]byte, error) {
					signatures++
					return ed25519.Sign(private, b), nil
				}
				nonce := [32]byte{16, byte(i)}
				got, sig, err := state.answerPlan(ctx, s, reader, authority, source, pk, signer, nonce, plan, custody)
				if err != ErrConflict || sig != nil || got != (teardownproof.PairedRevalidation{}) || ctx.Err() != nil ||
					reads != tc.read || signatures != tc.signatures {
					t.Fatal("account change did not stop the plan response", reads, signatures, err)
				}
				if saved, err := restore(*state); err == nil || saved != nil {
					t.Fatal("issuer recovered with a disabled administrator", err)
				}
				set("UPDATE auth_users SET disabled_at=NULL WHERE id=$1 AND platform_admin AND disabled_at IS NOT NULL")
				nonce[0]++
				got, sig, err = state.answerPlan(ctx, s, reader, authority, source, pk, signer, nonce, plan, custody)
				message, messageErr := state.expected.PlanMessage(plan, nonce)
				if err != nil || messageErr != nil || got != state.expected || !ed25519.Verify(public, message, sig) ||
					reads != tc.read+4 || signatures != tc.signatures+1 {
					t.Fatal("missing fresh plan reply after account restoration", reads, signatures, err, messageErr)
				}
			})
		}
		during = func() {
			change("UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1", origin.MachineID)
		}
		refuse("reservation during signing", *state, [32]byte{13}, pk, 1)
		refuse("reservation restored", *state, [32]byte{14}, pk, 0)
		rejectRecovery("reservation restored", *state)
		var count int
		if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != 1 {
			t.Fatal("unexpected audit count", count, err)
		}
	})
}
