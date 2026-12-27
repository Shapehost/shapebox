//go:build integration

package machines

import (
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
	"github.com/shapehost/shapebox/internal/teardownproof"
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
		authority, tip, nonces := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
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
		var successor teardownAssignmentAnchor
		var recheck func()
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
			successor = refresh.expected.Successor
			recheck = func() {
				checkHTTPSPairedPlan(t, f.Owner, pool, authority, source, nonces, *refresh)
				checkHTTPSRevalidation(t, f.Owner, pool, authority, pins, source, nonces, refresh.expected.ExpiresAt, refresh.expected, refresh.answer)
			}
		} else {
			out, err := s.reviewAndReleaseTeardownAssignments(request, reader, authority, pins, source, sign, nil)
			if err != nil || out == nil {
				t.Fatal("authenticated assignment handoff", err)
			}
			released = out.inventory
			successor = out.revalidation.expected.Successor.Anchor
			recheck = func() {
				checkHTTPSAssignmentPlan(t, f.Owner, pool, authority, source, nonces, out)
				checkHTTPSRevalidation(t, f.Owner, pool, authority, pins, source, nonces, out.revalidation.expected.ExpiresAt, out.revalidation.expected, out.revalidation.answer)
			}
		}
		if successor.Seq != tip.Seq+1 || calls != 1 || !ed25519.Verify(scope.Key[:], released.Body, released.Signature) {
			t.Fatal("expected one review of a signed inventory")
		}
		sum := sha256.Sum256(released.Body)
		var ok bool
		err := f.Owner.QueryRowContext(ctx, `SELECT count(*)=1 AND count(*) FILTER (WHERE
 e.seq=$1 AND e.prev_hash=$2 AND e.actor_id=$3 AND e.platform_admin AND e.authn_method='session'
 AND e.auth_session_id=$4 AND e.details->>'second_admin_id'=$5 AND e.target_id=$6
 AND e.operation_id=$7 AND e.details->>'inventory_sha256'=$8 AND e.details->>'approval_sha256'=$9 AND e.outcome='succeeded'
 AND h.seq=e.seq AND h.row_hash=e.row_hash AND h.row_hash=$10)=1
 FROM audit_events e CROSS JOIN audit_chain_head h WHERE e.action='node.inventory.export'`,
			tip.Seq+1, tip.Hash[:], scope.Actor, requester.SessionID, pins.SecondAdmin, scope.NodeID,
			scope.Challenge, hex.EncodeToString(sum[:]), expected[0], successor.Hash[:]).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("expected one export attributed to the authenticated requester", err)
		}
		authority.Retained = tip
		recheck()
		if calls != 1 {
			t.Fatal("refresh requested another approval round")
		}
	})
}

// The issuer gets neither the login contexts nor the approval collector.
// Exercise the same post-export checks for each signed response format.
func checkHTTPSRevalidation[T interface {
	comparable
	Message([32]byte) ([]byte, error)
}](t *testing.T, owner, pool *sql.DB, authority teardownAssignmentAuthority, pins teardownExportPins, source teardownReviewSource, nonces map[[32]byte]bool, expires int64, want T,
	answer func(context.Context, *Store, *Store, teardownAssignmentAuthority, teardownReviewSource, [32]byte, teardownReviewSigner, [32]byte) (T, []byte, error)) {
	t.Helper()
	ctx := t.Context()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	setRole := func(actor string, active bool) {
		t.Helper()
		result, err := owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=$2 WHERE id=$1 AND platform_admin<>$2", actor, active)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("expected one administrator transition", n, err)
		}
	}
	var sequence byte
	probe := func(name string, accept bool, during func()) {
		t.Helper()
		sequence++
		nonce := [32]byte{sequence}
		before, signs := len(nonces), 0
		sign := func(step context.Context, raw []byte) ([]byte, error) {
			deadline, bounded := step.Deadline()
			if !bounded || deadline.After(time.Unix(expires, 0)) || !time.Now().Before(deadline) {
				t.Fatal(name, "response outside signed deadline")
			}
			if step.Err() != nil || signs != 0 || owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
				t.Fatal(name, "unexpected response signing state")
			}
			signs++
			sig := ed25519.Sign(private, raw)
			if during != nil {
				during()
			}
			return sig, nil
		}
		got, sig, err := answer(ctx, NewStore(owner), NewStore(pool), authority, source, [32]byte(public), sign, nonce)
		if !accept {
			var zero T
			if err != ErrConflict || ctx.Err() != nil || got != zero || sig != nil || (signs == 1) != (during != nil) {
				t.Fatal(name, "unexpected revalidation result", signs, err)
			}
			return
		}
		message, msgErr := want.Message(nonce)
		other, replayErr := want.Message([32]byte{sequence, 1})
		if err != nil || got != want || signs != 1 || len(nonces) != before+4 || msgErr != nil || replayErr != nil ||
			!ed25519.Verify(public, message, sig) || ed25519.Verify(public, other, sig) {
			t.Fatal(name, "missing fresh witnessed response", err, msgErr, replayErr)
		}
	}
	probe("authenticated export", true, nil)
	for _, actor := range []string{pins.Scope.Actor, pins.SecondAdmin} {
		probe("demotion during signing", false, func() { setRole(actor, false) })
		probe("demoted before signing", false, nil)
		setRole(actor, true)
		probe("restored administrator", true, nil)
	}
	probe("audit advance during signing", false, func() {
		tx, err := owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		event := audit.Admin(pins.Scope.Actor, "node.revoke", audit.OutcomeSucceeded).Target("", "other").With("previous_state", "Validating")
		if err := audit.RecordAndCommit(ctx, tx, event); err != nil {
			t.Fatal(err)
		}
	})
	probe("superseded export", false, nil)
	var exports int
	if err := owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&exports); err != nil || exports != 1 {
		t.Fatal("refresh changed the export count", exports, err)
	}
}

// The plan and workspace digests model a separate locked reviewer. Bind
// them to the delivered signature and witnessed checkpoint, then challenge
// both observation purposes without the original authenticated request.
func checkHTTPSAssignmentPlan(t *testing.T, owner, pool *sql.DB, authority teardownAssignmentAuthority, source teardownReviewSource, nonces map[[32]byte]bool, handoff *teardownAssignmentHandoff) {
	t.Helper()
	ctx := t.Context()
	response := handoff.revalidation
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	checkpoint, err := json.Marshal(handoff.successor)
	if err != nil || handoff.successor != response.expected.Successor {
		t.Fatal("assignment checkpoint differs from the HTTPS export", err)
	}
	install := response.pins.Scope.Installation
	plan := teardownproof.AssignmentPlan{
		Plan: sha256.Sum256([]byte("reviewed plan")), Request: sha256.Sum256([]byte("workspace request")), Graph: sha256.Sum256([]byte("workspace graph")),
		Signature: sha256.Sum256(handoff.inventory.Signature), Checkpoint: sha256.Sum256(checkpoint), ResponseKey: [32]byte(public),
		PlanFile: install.PlanFile, Intent: install.Intent, Complete: install.Complete, DataIdentity: install.DataIdentity,
	}
	pin, err := response.expected.PlanCommitment(plan)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the same challenge for the two successes so only the signed
	// purpose distinguishes their replies. Never reuse a witness nonce.
	nonce := [32]byte{41}
	review, err := response.expected.PlanMessage(plan, nonce)
	if err != nil {
		t.Fatal(err)
	}
	preApply, err := response.expected.PreApplyMessage(plan, nonce)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := response.expected.Message(nonce)
	if err != nil {
		t.Fatal(err)
	}
	for i, answer := range []struct {
		name      string
		preApply  bool
		want, bad []byte
	}{
		{"plan", false, review, preApply},
		{"pre-apply", true, preApply, review},
	} {
		respond := response.answerPlan
		if answer.preApply {
			respond = response.answerPreApply
		}
		for failAt := 0; failAt <= 4; failAt++ {
			challenge := nonce
			if failAt != 0 {
				challenge[1], challenge[2] = byte(i), byte(failAt)
			}
			before, reads, signs := len(nonces), 0, 0
			check := func(step context.Context) {
				t.Helper()
				end, ok := step.Deadline()
				if !ok || end.After(time.Unix(response.expected.ExpiresAt, 0)) || assignmentReviewExpired(step) ||
					owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
					t.Fatal(answer.name, "unbounded callback or retained SQL connection")
				}
			}
			custody := func(step context.Context) ([32]byte, error) {
				check(step)
				reads++
				if reads == failAt {
					if reads%2 == 1 {
						return pin, ErrConflict
					}
					changed := pin
					changed[0] ^= 1
					return changed, nil
				}
				return pin, nil
			}
			sign := func(step context.Context, raw []byte) ([]byte, error) {
				check(step)
				if reads != 2 || signs != 0 || len(nonces) != before+4 {
					t.Fatal(answer.name, "unexpected signing order", reads, signs, len(nonces)-before)
				}
				signs++
				return ed25519.Sign(private, raw), nil
			}
			got, sig, err := respond(ctx, NewStore(owner), NewStore(pool), authority, source, plan.ResponseKey, sign, challenge, plan, custody)
			if failAt != 0 {
				if err != ErrConflict || got != (teardownproof.Revalidation{}) || sig != nil || ctx.Err() != nil ||
					reads != failAt || (signs == 1) != (failAt > 2) || len(nonces)-before != 2*(failAt-1) {
					t.Fatal(answer.name, "unexpected custody refusal", failAt, reads, signs, len(nonces)-before, err)
				}
				continue
			}
			if err != nil || got != response.expected || signs != 1 || reads != 4 || len(nonces) != before+8 ||
				!ed25519.Verify(public, answer.want, sig) || ed25519.Verify(public, answer.bad, sig) || ed25519.Verify(public, plain, sig) {
				t.Fatal(answer.name, "missing or misbound HTTPS export observation", err)
			}
		}
	}
}
