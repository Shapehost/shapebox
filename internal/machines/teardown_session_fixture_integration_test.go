//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// These aliases are available only to the external integration test.
type TeardownFixtureCommitment = teardownCommitment
type TeardownFixtureDelivery = teardownDelivery

// RunTeardownSessionFixture lets the external HTTPS test exercise both
// issuer paths without exposing their inventory or authority to the client.
// Like the assignment reader fixture, it borrows the suite database factory
// and must run serially.
func RunTeardownSessionFixture(t *testing.T, history string, login func(*sql.DB, [2]string, [2]ed25519.PrivateKey) (auth.Principal, [2]TeardownFixtureDelivery, TeardownSessionCollector)) {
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
		actors := [2]string{scope.Actor, pins.SecondAdmin}
		requester, recipients, collect := login(f.Owner, actors, keys)
		if recipients[0] == nil || recipients[1] == nil || collect == nil || !requester.User.PlatformAdmin || requester.User.ID != scope.Actor || !commandID.MatchString(requester.SessionID) {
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
		var expected [2]string
		calls := 0
		request = WithTeardownSessionCollector(request, func(step context.Context, statement []byte, submit func(context.Context, auth.Principal, []byte) error) error {
			calls++
			if expected[0] == "" || expected[0] != expected[1] {
				t.Fatal("live offer preceded independent review")
			}
			if f.Owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
				t.Fatal("issuer retained a database connection across HTTPS approvals")
			}
			return collect(step, statement, submit)
		})
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		reader := NewStore(pool)
		var deliver [2]teardownDelivery
		for i := range deliver {
			deliver[i] = func(step context.Context, message teardownCommitment) (teardownCommitment, error) {
				if step.Err() != nil || expected[i] != "" || calls != 0 || f.Owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
					t.Fatal("unexpected approval commitment or open snapshot")
				}
				ack, err := recipients[i](step, message)
				if err != nil || ack != message || ack.Actor != actors[i] || ack.Key != pins.Keys[i] || !commandHash.MatchString(ack.Digest) {
					t.Fatal("invalid administrator acknowledgement", i)
				}
				expected[i] = ack.Digest
				return ack, nil
			}
		}
		request = withTeardownApprovalReview(request, teardownApprovalReview{
			store: s, reader: reader, authority: authority, pins: pins, source: source, paired: history == "authorized",
			deliver: deliver,
		})
		sign := func(_ context.Context, raw []byte) ([]byte, error) {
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
			scope.Challenge, hex.EncodeToString(sum[:]), expected[0]).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("expected one export attributed to the authenticated requester", err)
		}
	})
}
