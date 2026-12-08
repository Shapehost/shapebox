//go:build integration

package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestRecordAndCommitAsRuntimeRole runs the write path of every producer
// under the SEC-07 role split (Q12, K8): the control plane's runtime role
// appends events concurrently and the chain verifies; then each way to
// change or remove the recorded rows or to switch off their triggers,
// through the runtime role's own credential, is refused by PostgreSQL's
// privileges, and the chain still verifies to the same head.
func TestRecordAndCommitAsRuntimeRole(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	// The test's own action table, owned by the owner like every table.
	if _, err := f.Owner.ExecContext(ctx, `CREATE TABLE audited_action(id int PRIMARY KEY, n int NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if err := migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	rt := f.Runtime
	const n = 24
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- record(t, ctx, rt, Recorder{}, i, revokeEvent(i))
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("runtime role append", err)
		}
	}
	r := verify(t, ctx, rt)
	if r.Result != ResultPassUnanchoredTail || r.LastSeq != n {
		t.Fatalf("%+v", r)
	}
	// The runtime role can append, so it is a writer for the verifier.
	if _, err := VerifyDatabase(ctx, rt, 1, false); !errors.Is(err, ErrWriterRole) {
		t.Fatal("runtime role verified as a reader", err)
	}
	for _, q := range []string{
		`UPDATE audit_events SET details='{}' WHERE seq=3`,
		`UPDATE audit_events SET row_hash=row_hash WHERE seq=` + fmt.Sprint(n),
		`DELETE FROM audit_events WHERE seq=` + fmt.Sprint(n),
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`TRUNCATE audit_chain_head`,
		`DELETE FROM audit_chain_head`,
		`ALTER TABLE audit_events DISABLE TRIGGER ALL`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_truncate`,
		`ALTER TABLE audit_chain_head DISABLE TRIGGER audit_chain_head_advance`,
		`DROP TRIGGER audit_events_append_only ON audit_events`,
		`SET session_replication_role = replica`,
	} {
		_, err := rt.ExecContext(ctx, q)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", q, err)
		}
	}
	// A tail cut through the runtime role in one transaction is refused too.
	tx, err := rt.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM audit_events WHERE seq>20`)
	tx.Rollback()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("tail delete", err)
	}
	after := verify(t, ctx, rt)
	if after.Result != ResultPassUnanchoredTail || after.LastSeq != n {
		t.Fatalf("chain changed: %+v", after)
	}
	if got := count(t, ctx, rt, `SELECT count(*) FROM audit_events`); got != n {
		t.Fatal("rows", got)
	}
}
