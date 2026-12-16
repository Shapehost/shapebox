//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Pause only the first completed rollback of the original caller. PostgreSQL
// has released the admission locks but Create has not begun its next attempt.
type placementRollbackGate struct {
	once               sync.Once
	rolledBack, resume chan struct{}
	done               <-chan struct{}
}

func (g *placementRollbackGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (g *placementRollbackGate) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	if q.Err == nil && q.CommandTag.String() == "ROLLBACK" {
		g.once.Do(func() {
			close(g.rolledBack)
			select {
			case <-g.resume:
			case <-g.done:
			}
		})
	}
}

func TestPlacementRetryAfterInterveningClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"same request", nil},
		{"different template", ErrConflict},
		{"different key", ErrQuotaExceeded},
		{"operator demoted", ErrUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := schedulingFixture(t)
			f.capacity(t, "node-a", 1)
			f.node(t, "node-b", "b1", 1)
			history := placementHistory(t, f)
			ctx, cancel := context.WithTimeout(f.ctx, 12*time.Second)
			defer cancel()
			if err := f.s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: slotMiB, DiskMiB: slotMiB}); err != nil {
				t.Fatal(err)
			}
			key, template := "same", f.template.ID
			switch tc.want {
			case ErrQuotaExceeded:
				key = "different"
			case ErrConflict:
				spec := f.template.Spec
				spec.Name = "other"
				other, _, err := f.s.RegisterTemplate(ctx, "admin", strings.Repeat("3", 32), spec)
				if err != nil {
					t.Fatal(err)
				}
				template = other.ID
			}
			before := auditCount(t, ctx, f.db)
			conn, err := f.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			gate := &placementRollbackGate{rolledBack: make(chan struct{}), resume: make(chan struct{}), done: ctx.Done()}
			var original *Store
			if err = conn.Raw(func(raw any) error {
				cfg := raw.(*stdlib.Conn).Conn().Config()
				cfg.Tracer = gate
				original = NewStore(stdlib.OpenDB(*cfg))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { original.db.Close() })
			hold := func(node string) func() {
				t.Helper()
				tx, err := f.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { tx.Rollback() })
				var got string
				if err := tx.QueryRowContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", node).Scan(&got); err != nil {
					t.Fatal(err)
				}
				return func() {
					if err := tx.Rollback(); err != nil {
						t.Fatal(err)
					}
				}
			}
			freeA, freeB := hold("node-a"), hold("node-b")
			type outcome struct {
				m      Machine
				replay bool
				err    error
			}
			result := make(chan outcome, 1)
			go func() {
				m, replayed, err := original.Create(ctx, "operator", "project", "same", f.template.ID)
				result <- outcome{m, replayed, err}
			}()
			select {
			case <-gate.rolledBack:
			case got := <-result:
				t.Fatal("no contention rollback", got.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			assertAdmissionRows(t, f.db, ctx, 0)
			freeB()
			winner, replayed, err := f.s.Create(ctx, "operator", "project", key, template)
			if err != nil || replayed || winner.NodeID != "node-b" || winner.TemplateID != template {
				t.Fatal("intervening admission", winner, replayed, err)
			}
			event := assertPlacementClaim(t, f, winner, true, true)
			page := history(winner, -1)
			if len(page.Events) != 1 || page.Revision != 0 || page.Events[0].OperationID != winner.OperationID {
				t.Fatal("unexpected request history")
			}
			if tc.want == ErrUnauthorized {
				if _, err = f.db.ExecContext(ctx, "UPDATE project_memberships SET role='viewer' WHERE project_id='project' AND user_id='operator'"); err != nil {
					t.Fatal(err)
				}
			}
			freeA()
			close(gate.resume)
			got := <-result
			if tc.want == nil {
				if got.err != nil || !got.replay || !reflect.DeepEqual(got.m, winner) {
					t.Fatal("retry changed assignment", got)
				}
			} else if !errors.Is(got.err, tc.want) || got.replay || !reflect.DeepEqual(got.m, Machine{}) {
				t.Fatal("unexpected retry result", got)
			}
			if assertPlacementClaim(t, f, winner, true, true) != event || auditCount(t, ctx, f.db) != before+1 {
				t.Fatal("retry changed original event or audit count")
			}
			if !reflect.DeepEqual(page, history(winner, -1)) || len(history(winner, 0).Events) != 0 {
				t.Fatal("operation history drift")
			}
			assertAdmissionRows(t, f.db, ctx, 1)
			assertCapacityInvariant(t, f.db, ctx)
		})
	}
}
