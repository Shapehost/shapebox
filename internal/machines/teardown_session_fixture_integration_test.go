//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// RunTeardownSessionFixture lets the external HTTPS test exercise both
// issuer paths without exposing their inventory or authority to the client.
// Like the assignment reader fixture, it borrows the suite database factory
// and must run serially.
func RunTeardownSessionFixture(t *testing.T, history string, login func(*sql.DB, [2]string, [2]ed25519.PrivateKey) (auth.Principal, func(string), TeardownSessionCollector)) {
	t.Helper()
	if login == nil || (history != "ordinary assignment" && history != "authorized") {
		t.Fatal("expected an authenticated assignment or paired review")
	}
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, history, func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, _ Command) {
		registerSecondAdmin(t, f.Owner)
		pins := teardownExportPins{Scope: scope, SecondAdmin: "second"}
		var keys [2]ed25519.PrivateKey
		for i := range keys {
			public, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			keys[i], pins.Keys[i] = private, [32]byte(public)
			defer clear(private)
		}
		// Both successful logins append to the chain. Capture the witnessed
		// predecessor only after those writes have completed.
		requester, commit, collect := login(f.Owner, [2]string{scope.Actor, pins.SecondAdmin}, keys)
		if commit == nil || collect == nil || !requester.User.PlatformAdmin || requester.User.ID != scope.Actor || !commandID.MatchString(requester.SessionID) {
			t.Fatal("missing authenticated teardown requester")
		}
		var loggedIn bool
		if err := f.Owner.QueryRowContext(ctx, `SELECT count(*)=2 AND count(DISTINCT e.actor_id)=2
 FROM audit_events e JOIN auth_sessions s ON s.id=e.auth_session_id AND s.user_id=e.actor_id
 WHERE e.action='auth.login' AND e.outcome='succeeded' AND e.platform_admin AND e.target_id=s.id
 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
 AND ((e.actor_id=$1 AND s.id=$2) OR e.actor_id=$3)`,
			scope.Actor, requester.SessionID, pins.SecondAdmin).Scan(&loggedIn); err != nil || !loggedIn {
			t.Fatal("expected two audited administrator logins with live sessions", err)
		}
		authority, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
		pins.Tip = tip
		request := audit.WithRequest(ctx, audit.Request{UserID: scope.Actor, AuthnMethod: audit.AuthnSession, AuthSessionID: requester.SessionID})
		var expected string
		calls := 0
		request = WithTeardownSessionCollector(request, func(step context.Context, statement []byte, submit func(context.Context, auth.Principal, []byte) error) error {
			calls++
			if expected == "" {
				t.Fatal("live offer preceded independent review")
			}
			if f.Owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
				t.Fatal("issuer retained a database connection across HTTPS approvals")
			}
			return collect(step, statement, submit)
		})
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		reader := NewStore(pool)
		started := time.Now().Unix()
		sign := func(step context.Context, raw []byte) ([]byte, error) {
			// The assignment issuer uses time.Now internally. Synchronize only
			// the issuance second, then reconstruct every field (including
			// expiry) from fresh snapshots before the issuer builds its offer.
			var window struct{ IssuedAt int64 }
			if expected != "" || calls != 0 || json.Unmarshal(raw, &window) != nil || window.IssuedAt < started || window.IssuedAt > time.Now().Unix() {
				t.Fatal("unexpected issuance window or repeated review")
			}
			clock := func() time.Time { return time.Unix(window.IssuedAt, 0) }
			resign := func(_ context.Context, body []byte) ([]byte, error) { return ed25519.Sign(key, body), nil }
			var candidate teardownAssignmentReview
			if history == "authorized" {
				inv, err := s.reviewTeardownJournal(step, source, resign, clock)
				if err != nil {
					t.Fatal("independent paired review", err)
				}
				candidate.inventory = *inv
			} else {
				review, err := s.reviewTeardownWithAssignments(step, reader, authority, source, resign, clock)
				if err != nil {
					t.Fatal("independent assignment review", err)
				}
				candidate = *review
			}
			reviewed, err := pins.statement(candidate)
			if err != nil || !bytes.Equal(raw, candidate.inventory.Body) {
				t.Fatal("independent inventory mismatch", err)
			}
			digest := sha256.Sum256(reviewed)
			expected = hex.EncodeToString(digest[:])
			commit(expected)
			return ed25519.Sign(key, raw), nil
		}
		var released teardownSignedReview
		if history == "authorized" {
			signed, err := s.reviewTeardownJournal(request, source, sign, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			out, refresh, err := s.releaseTeardownPairsWithRefresh(request, reader, authority, pins, source, *signed, nil)
			if err != nil || out == nil || refresh == nil {
				t.Fatal("authenticated paired handoff", err)
			}
			released = *out
		} else {
			out, err := s.reviewAndReleaseTeardownAssignments(request, reader, authority, pins, source, sign, nil)
			if err != nil || out == nil {
				t.Fatal("authenticated assignment handoff", err)
			}
			released = out.inventory
		}
		if calls != 1 || !ed25519.Verify(scope.Key[:], released.Body, released.Signature) {
			t.Fatal("expected one review of a signed inventory")
		}
		sum := sha256.Sum256(released.Body)
		var ok bool
		err := f.Owner.QueryRowContext(ctx, `SELECT count(*)=1 AND count(*) FILTER (WHERE
 e.seq=$1 AND e.prev_hash=$2 AND e.actor_id=$3 AND e.platform_admin AND e.authn_method='session'
 AND e.auth_session_id=$4 AND e.details->>'second_admin_id'=$5 AND e.target_id=$6
 AND e.operation_id=$7 AND e.details->>'inventory_sha256'=$8 AND e.details->>'approval_sha256'=$9 AND e.outcome='succeeded'
 AND h.seq=e.seq AND h.row_hash=e.row_hash)=1
 FROM audit_events e CROSS JOIN audit_chain_head h WHERE e.action='node.inventory.export'`,
			tip.Seq+1, tip.Hash[:], scope.Actor, requester.SessionID, pins.SecondAdmin, scope.NodeID,
			scope.Challenge, hex.EncodeToString(sum[:]), expected).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("expected one export attributed to the authenticated requester", err)
		}
	})
}
