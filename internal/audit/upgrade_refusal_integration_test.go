//go:build integration

package audit

import (
	"context"
	"testing"
	"time"
)

func TestUpgradeRefusalIndependentWrite(t *testing.T) {
	db, ctx := fixture(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO audited_action(id) VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	u := NewUpgradeRefusals("admin")
	now := time.Now()
	u.now = func() time.Time { return now }
	request, cancel := context.WithCancel(refusalContext(ctx, "admin", "session"))
	cancel()
	u.Record(request, db, "node-a", "conflict")
	u.Record(refusalContext(ctx, "admin", "second"), db, "node-b", "conflict")
	if u.Failures() != 0 || count(t, ctx, db, "SELECT count(*) FROM audited_action") != 0 || verify(t, ctx, db).Events != 1 {
		t.Fatalf("unexpected rollback or audit result, failures=%d", u.Failures())
	}
	if count(t, ctx, db, `SELECT count(*) FROM audit_events WHERE
 action='node.upgrade.authorize' AND outcome='refused' AND reason_code='conflict'
 AND actor_id='admin' AND platform_admin AND auth_session_id='session'
 AND target_kind='node' AND target_id='node-a' AND operation_id=''
 AND details='{"suppressed":0}'::jsonb`) != 1 {
		t.Fatal("wrong refusal row")
	}
	now = now.Add(time.Minute)
	u.Record(request, nil, "node-a", "conflict")
	u.Record(request, db, "node-b", "conflict")
	now = now.Add(time.Minute)
	u.Record(request, db, "node-b", "conflict")
	if verify(t, ctx, db).Events != 2 || count(t, ctx, db, `SELECT count(*) FROM audit_events WHERE seq=2 AND details='{"suppressed":2}'::jsonb`) != 1 {
		t.Fatal("lost suppression counts across unavailable database")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	u.Record(request, db, "node-a", "unauthorized")
	u.Record(request, db, "node-b", "unauthorized")
	if u.Failures() != 2 {
		t.Fatalf("failed writes=%d", u.Failures())
	}
}
