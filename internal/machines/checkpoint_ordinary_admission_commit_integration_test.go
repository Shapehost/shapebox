//go:build integration

package machines

import (
	"context"
	"database/sql"
	"testing"
)

// A lost admission acknowledgement may persist a request, but replay
// must preserve its operation, command, audit event and reservation chain.
func ordinaryAdmissionConfirmation[T any](t *testing.T, ctx context.Context, s *Store, db *sql.DB, action string, admit func(*Store) (T, bool, error)) {
	t.Helper()
	count := auditCount(t, ctx, db)
	var original string
	holds := func() string {
		t.Helper()
		var raw string
		err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY machine_id) FROM machine_reservations r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY checkpoint_id) FROM machine_checkpoint_reservations r))::text`).Scan(&raw)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := holds()
	snapshotCommitSequence(t, ctx, s, admit, func(committed bool) {
		t.Helper()
		var ops, commands, events int
		var stored string
		err := db.QueryRowContext(ctx, `SELECT count(*),count(COALESCE(d.operation_id,c.operation_id)),count(e.id),
 COALESCE(min(jsonb_build_array(o.id,d.command,c.command,e.id)::text),'')
 FROM operations o
 LEFT JOIN checkpoint_ordinary_resume_disposals d ON d.operation_id=o.id
 LEFT JOIN checkpoint_ordinary_resume_cleanups c ON c.operation_id=o.id
 LEFT JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested'
 WHERE o.project_id=$1 AND o.action=$2`, execProject, action).Scan(&ops, &commands, &events, &stored)
		want := 0
		if committed {
			want = 1
			if original == "" {
				original = stored
			}
		}
		if err != nil || ops != want || commands != want || events != want || stored != original || auditCount(t, ctx, db) != count+want || holds() != before {
			t.Fatal("admission accounting", action, ops, commands, events, err)
		}
	})
}
