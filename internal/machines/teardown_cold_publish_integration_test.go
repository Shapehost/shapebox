//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

// Use the same signed inventory and both original approvals for every
// comparison. Only the exact publication may provision a fresh responder.
func (f coldPublicationFixture) publishForProcess(t *testing.T, ctx context.Context, key [32]byte, dir string, checkRefusals bool) [32]byte {
	t.Helper()
	var pin [32]byte
	publish := func(t *testing.T, name string) {
		t.Helper()
		path := filepath.Join(dir, "successor")
		if name != "exact" {
			path += "." + name
		}
		authority, approvals := f.authority, f.approvals
		if name == "missing_approval" {
			approvals[1] = nil
		}
		if name == "wrong_successor" {
			authority.Retained.Hash[0] ^= 1
		}
		admin := func(enabled bool) {
			t.Helper()
			result, err := f.owner.db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=$1 WHERE id=$2 AND platform_admin<>$1", enabled, f.pins.SecondAdmin)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatal("expected second administrator status change", n, err)
			}
		}
		calls := 0
		authority.Fetch = func(step context.Context, id string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			calls++
			refusal := calls == 2 && (name == "late_snapshot" || name == "interrupt" || name == "stale_phase" || name == "late_retention" || name == "cross_phase_replay")
			if refusal {
				f.fault(name)
			}
			head, sig, err := f.authority.Fetch(step, id, nonce)
			if refusal {
				if err != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil {
					t.Fatal("released disputed witness response", err)
				}
				return head, sig, err
			}
			if err != nil {
				t.Fatal(err)
			}
			if calls == 2 {
				if name == "late_witness" {
					return teardownAssignmentAnchor{}, nil, ErrConflict
				}
				if name == "late_admin" {
					admin(false)
				}
			}
			return head, sig, nil
		}
		if name == "late_admin" {
			defer func() {
				if calls >= 2 {
					admin(true)
				}
			}()
		}
		got, err := f.reader.publishColdSuccessor(ctx, path, key, authority, f.pins, f.inventory, approvals)
		expectedCalls := 2
		switch name {
		case "missing_approval":
			expectedCalls = 0
		case "wrong_successor":
			expectedCalls = 1
		}
		if calls != expectedCalls {
			t.Fatal("unexpected publisher challenges", calls, expectedCalls, err)
		}
		if name != "exact" && (err != ErrConflict || got != [32]byte{}) {
			t.Fatal("released disputed successor", err)
		}
		if expectedCalls < 2 {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("publication despite invalid initial evidence", err)
			}
			return
		}
		// Late refusal withholds the digest and leaves the original file for review.
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		checked, verifyErr := f.pins.verify(teardownAssignmentReview{inventory: f.inventory}, f.approvals)
		if verifyErr != nil {
			t.Fatal(verifyErr)
		}
		want, encodeErr := encodeColdSuccessorRecord(f.pins, checked.pairedObservation(f.authority.Retained), key, [32]byte(f.authority.Witness))
		if encodeErr != nil || !bytes.Equal(raw, want) {
			t.Fatal("unexpected publication bytes", encodeErr)
		}
		if name == "exact" {
			if err != nil || got != sha256.Sum256(raw) {
				t.Fatal("unverified successor digest", err)
			}
			pin = got
		}
	}
	if checkRefusals {
		for _, name := range []string{"missing_approval", "wrong_successor", "late_witness", "late_admin", "late_snapshot", "interrupt", "stale_phase", "late_retention", "cross_phase_replay", "exact"} {
			if !t.Run(name, func(t *testing.T) { publish(t, name) }) {
				t.FailNow()
			}
		}
	} else {
		publish(t, "exact")
	}
	return pin
}
