//go:build integration

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/operations"
)

// Drop the commit reply after PostgreSQL has made the deletion durable.
type pruneConnector struct{ driver.Connector }
type pruneConn struct{ *stdlib.Conn }
type pruneTx struct{ driver.Tx }

var errPruneReply = errors.New("lost prune acknowledgement")

func (c pruneConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return pruneConn{conn.(*stdlib.Conn)}, nil
}
func (c pruneConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return pruneTx{tx}, nil
}
func (tx pruneTx) Commit() error {
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	return errPruneReply
}

func TestOutboxPruningCommitAccounting(t *testing.T) {
	db, ctx := metricsDatabase(t)
	s := operations.Store{DB: db}
	op, _, err := s.Admit(ctx, operations.Request{ProjectID: "project", Action: "machine.create", IdempotencyKey: "batch", DesiredState: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT n::text,$1,'machine.runtime_observed',n,'{}',now()-interval '2 days' FROM generate_series(1,2002) n`, op.ID); err != nil {
		t.Fatal(err)
	}
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var fault *sql.DB
	if err = conn.Raw(func(raw any) error {
		cfg := raw.(*stdlib.Conn).Conn().Config()
		fault = sql.OpenDB(pruneConnector{stdlib.GetConnector(*cfg)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer fault.Close()
	// Restart the scheduler after each pass. Its confirmation counter is
	// scoped to this process, so a failed reply cannot be reconstructed.
	for i, want := range []int64{0, 1000, 1, 0} {
		store := s
		if i == 0 {
			store.DB = fault
		}
		type outcome struct {
			rows int64
			err  error
		}
		done := make(chan outcome, 1)
		stop := startOutboxPruning(ctx, false, time.Hour, func(batch context.Context, window time.Duration, limit int) (int64, error) {
			n, err := store.PruneRuntimeEvents(batch, window, limit)
			done <- outcome{n, err}
			return n, err
		}, m)
		// Wait until the scheduler has recorded the pass before stopping it.
		// Canceling earlier would treat a failed reply as normal shutdown.
		until := time.Now().Add(10 * time.Second)
		completed := fmt.Sprintf("shapebox_background_loop_duration_seconds_count{loop=\"outbox_prune\"} %d\n", i+1)
		for !strings.Contains(scrape(t, m), completed) {
			if time.Now().After(until) {
				stop()
				t.Fatal("cleanup did not complete", i)
			}
			time.Sleep(10 * time.Millisecond)
		}
		stop()
		got := <-done
		if got.rows != want || (i == 0 && !errors.Is(got.err, errPruneReply)) || (i > 0 && got.err != nil) {
			t.Fatal("cleanup result", i, got.rows, got.err)
		}
		var remaining int
		err = db.QueryRowContext(ctx, `SELECT count(*) FROM outbox_events WHERE event_type='machine.runtime_observed' HAVING bool_or(operation_revision=2002)`).Scan(&remaining)
		if err != nil || remaining != []int{1002, 2, 1, 1}[i] {
			t.Fatal("durable rows", i, remaining, err)
		}
		out := scrape(t, m)
		total := []int{0, 1000, 1001, 1001}[i]
		if !strings.Contains(out, fmt.Sprintf("shapebox_outbox_pruned_total %d\n", total)) || !strings.Contains(out, "shapebox_background_loop_failures_total{loop=\"outbox_prune\"} 1\n") {
			t.Fatal("wrong cleanup counters", i)
		}
	}
}
