//go:build integration

package machines

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/faultnet"
)

// Hold a create after its placement writes but before its outbox insert.
// Interrupt it only when PostgreSQL and database/sql independently confirm
// an in-flight transaction and a saturated pool. Retry on that same pool.
func TestDatabaseOutageWithQueuedAdmissions(t *testing.T) {
	for name, mode := range map[string]faultnet.Mode{"refuse": faultnet.Refuse, "blackhole": faultnet.Blackhole} {
		t.Run(name, func(t *testing.T) {
			direct, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, direct, ctx, policy)
			pool, proxy := proxiedDB(t, ctx, db)
			pool.SetMaxOpenConns(1)
			s := NewStore(pool)
			holder, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback()
			if _, err = holder.ExecContext(ctx, "LOCK TABLE outbox_events IN SHARE MODE"); err != nil {
				t.Fatal(err)
			}
			wait := func(what string, condition func() bool) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for !condition() {
					if time.Now().After(deadline) {
						t.Fatal("did not observe", what)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			type result struct {
				machine  Machine
				replayed bool
				err      error
				expired  bool
			}
			attempts := []string{"first", "first", "other", "other"}
			done := make(chan result, len(attempts))
			submit := func(key string) {
				go func() {
					call, cancel := context.WithTimeout(ctx, 20*time.Second)
					defer cancel()
					m, replayed, err := s.Create(call, "operator", "project", key, template.ID)
					done <- result{m, replayed, err, call.Err() != nil}
				}()
			}
			submit(attempts[0])
			outboxWriters := func(waiting bool) int {
				t.Helper()
				var n int
				err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks
 WHERE relation='outbox_events'::regclass AND mode='RowExclusiveLock' AND (NOT $1 OR NOT granted)
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`, waiting).Scan(&n)
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
			wait("blocked outbox insert", func() bool { return outboxWriters(true) == 1 })
			before := pool.Stats().WaitCount
			for _, key := range attempts[1:] {
				submit(key)
			}
			wait("three queued creates", func() bool {
				st := pool.Stats()
				return st.InUse == 1 && st.WaitCount-before == 3
			})
			accepted := proxy.Accepted()
			proxy.Set(mode)
			for range attempts {
				got := <-done
				if got.expired {
					t.Fatal("caller deadline masked the database fault")
				}
				if got.err == nil || typedDomainError(got.err) || got.replayed || !reflect.DeepEqual(got.machine, Machine{}) {
					t.Fatalf("interrupted create: error=%v replay=%t machine returned=%t", got.err, got.replayed, got.machine.ID != "")
				}
			}
			if proxy.Accepted() <= accepted {
				t.Fatal("no queued caller reached the fault proxy")
			}
			if err = holder.Rollback(); err != nil {
				t.Fatal(err)
			}
			// A disconnected backend may remain blocked on the table until
			// the holder releases it. Verify the writer has actually gone.
			wait("interrupted transaction cleanup", func() bool { return outboxWriters(false) == 0 })
			assertAdmissionRows(t, db, ctx, 0)
			proxy.Set(faultnet.Forward)
			confirmed := map[string]bool{}
			for _, key := range attempts {
				m, replayed, err := s.Create(ctx, "operator", "project", key, template.ID)
				if err != nil || replayed != confirmed[key] {
					t.Fatalf("retry %s: replay=%t error=%v", key, replayed, err)
				}
				confirmed[key] = true
				var count int
				err = db.QueryRowContext(ctx, `SELECT count(*) FROM operations o
 JOIN machines m ON m.operation_id=o.id AND m.project_id=o.project_id
 JOIN machine_reservations r ON r.machine_id=m.id AND r.node_id=m.node_id AND r.project_id=m.project_id
 JOIN machine_incarnations i ON i.operation_id=o.id AND i.machine_id=m.id AND i.assignment_id=m.assignment_id
 JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested'
 WHERE o.project_id='project' AND o.action='machine.create' AND o.idempotency_key=$1 AND o.id=$2 AND m.id=$3 AND m.assignment_id=$4
 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND i.admission_result IS NOT NULL AND e.payload->>'assignment_id'=m.assignment_id`,
					key, m.OperationID, m.ID, m.AssignmentID).Scan(&count)
				if err != nil || count != 1 {
					t.Fatalf("inconsistent admission for %s: matches=%d error=%v", key, count, err)
				}
			}
			assertAdmissionRows(t, db, ctx, 2)
			assertCapacityInvariant(t, db, ctx)
			if pool.Stats().InUse != 0 {
				t.Fatal("pool connection still in use")
			}
		})
	}
}
