//go:build integration

package machines

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

func TestUpgradeHeartbeatLogin(t *testing.T) {
	f := upgradeSettlementWithValidity(t, 20*time.Minute)
	svc := auth.NewService(f.db)
	store := NewStore(f.db)
	const email = "issuer@example.test"
	password := rand.Text()
	if _, err := svc.RecoverLocalAdministrator(f.ctx, email, password); err != nil {
		t.Fatal(err)
	}
	login := func() auth.Principal {
		t.Helper()
		result, err := svc.Login(f.ctx, email, password)
		if err != nil {
			t.Fatal(err)
		}
		p, err := svc.Authenticate(f.ctx, result.SessionToken)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	operator := login()
	other := login()
	if operator.User.ID != other.User.ID || operator.SessionID == other.SessionID {
		t.Fatal("expected two distinct sessions for the administrator")
	}
	// The supervisor pins the older login's audit reference. A more recent
	// login by the same actor must not become the authorized session.
	event := func(t *testing.T, action string) string {
		t.Helper()
		var id string
		if err := f.db.QueryRowContext(f.ctx, `SELECT event_id FROM audit_events WHERE action=$1 AND actor_id=$2 AND auth_session_id=$3`,
			action, operator.User.ID, operator.SessionID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	loginEvent := event(t, "auth.login")
	actor := operator.User.ID
	evidence, proposal, invocation, body := heartbeatSourceFixture(t, f, "forward")
	observer := heartbeatTestWindow(t, f.ctx)
	canceled, stop := context.WithCancel(observer)
	stop()
	refuse := func(t *testing.T, ctx context.Context, who, id string, age time.Duration, want error) {
		t.Helper()
		r, err := store.ReviewUpgradeHeartbeatLogin(ctx, who, id, age, evidence)
		if !errors.Is(err, want) || r != (UpgradeHeartbeatReviewer{}) {
			t.Fatal("unexpected login review outcome", err)
		}
	}
	before := f.settlementSnapshot(t)
	for _, tc := range []struct {
		name, who, id string
		ctx           context.Context
		age           time.Duration
		want          error
	}{
		{"wrong_actor", strings.Repeat("c", 32), loginEvent, observer, time.Minute, ErrUnauthorized},
		{"missing_event", actor, strings.Repeat("d", 32), observer, time.Minute, ErrUnauthorized},
		{"session_as_event", actor, operator.SessionID, observer, time.Minute, ErrUnauthorized},
		{"malformed_actor", "Z" + actor[1:], loginEvent, observer, time.Minute, ErrInvalid},
		{"malformed_event", actor, loginEvent[:31], observer, time.Minute, ErrInvalid},
		{"negative_age", actor, loginEvent, observer, -time.Second, ErrInvalid},
		{"unbounded", actor, loginEvent, context.Background(), time.Minute, ErrInvalid},
		{"canceled", actor, loginEvent, canceled, time.Minute, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refuse(t, tc.ctx, tc.who, tc.id, tc.age, tc.want)
		})
	}
	r, err := store.ReviewUpgradeHeartbeatLogin(observer, actor, loginEvent, time.Minute, evidence)
	if err != nil || !r.ReadyFor(store, f.db) {
		t.Fatal("valid login review unavailable", err)
	}
	if wait, err := r.Register(f.ctx, other, time.Minute, proposal); wait != nil || !errors.Is(err, ErrUnauthorized) || !r.ReadyFor(store, f.db) {
		t.Fatal("another session matched or consumed the review", err)
	}
	if f.settlementSnapshot(t) != before {
		t.Fatal("login lookup changed settlement state")
	}
	wait, err := r.Register(f.ctx, operator, time.Minute, proposal)
	if err != nil || wait == nil {
		t.Fatal("reviewed session could not register", err)
	}
	t.Run("non_login_event", func(t *testing.T) {
		refuse(t, observer, actor, event(t, "node.upgrade.heartbeat.register"), time.Minute, ErrUnauthorized)
	})
	f.postHeartbeat(t, body)
	got, err := wait(f.ctx, invocation)
	if err != nil || got.Forward == nil || !got.Forward.Matches(proposal.Forward.HeartbeatAttempt) || got.Rollback != nil {
		t.Fatal("reviewed session could not confirm heartbeat", err)
	}

	// Keep the event unchanged and vary only the current account or session.
	for _, tc := range []struct{ name, update, restore, key string }{
		{"demoted", "UPDATE auth_users SET platform_admin=false WHERE id=$1", "UPDATE auth_users SET platform_admin=true WHERE id=$1", actor},
		{"disabled", "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1", "UPDATE auth_users SET disabled_at=NULL WHERE id=$1", actor},
		{"created_after_event", "UPDATE auth_sessions SET created_at=created_at+interval '1 minute' WHERE id=$1", "UPDATE auth_sessions SET created_at=created_at-interval '1 minute' WHERE id=$1", operator.SessionID},
		{"stale", "UPDATE auth_sessions SET created_at=created_at-interval '2 minutes' WHERE id=$1", "UPDATE auth_sessions SET created_at=created_at+interval '2 minutes' WHERE id=$1", operator.SessionID},
		{"expired", "UPDATE auth_sessions SET expires_at=expires_at-interval '30 days' WHERE id=$1", "UPDATE auth_sessions SET expires_at=expires_at+interval '30 days' WHERE id=$1", operator.SessionID},
		{"revoked", "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1", "UPDATE auth_sessions SET revoked_at=NULL WHERE id=$1", operator.SessionID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.db.ExecContext(f.ctx, tc.update, tc.key); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := f.db.ExecContext(f.ctx, tc.restore, tc.key); err != nil {
					t.Fatal(err)
				}
			}()
			refuse(t, observer, actor, loginEvent, time.Minute, ErrUnauthorized)
		})
	}
}
