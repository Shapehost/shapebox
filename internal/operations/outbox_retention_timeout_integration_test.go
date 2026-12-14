//go:build integration

package operations

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

// The driver normally sends a separate cancel request when a client deadline
// expires. A cleanup must release its locks even if that connection fails.
func TestRuntimeRetentionLostCancel(t *testing.T) {
	db, ctx := database(t)
	s := Store{DB: db}
	op, _, err := s.Admit(ctx, request("busy"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT n::text,$1,'machine.runtime_observed',n,'{}',now()-interval '2 days' FROM generate_series(1,1002) n`, op.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `CREATE TABLE retention_gate(id int);
 CREATE FUNCTION hold_batch() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM 1 FROM retention_gate; RETURN NULL; END $$;
 CREATE TRIGGER hold_batch AFTER DELETE ON outbox_events FOR EACH STATEMENT EXECUTE FUNCTION hold_batch()`); err != nil {
		t.Fatal(err)
	}
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	if _, err = gate.ExecContext(ctx, `LOCK TABLE retention_gate IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	var blockedBy int
	if err = gate.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&blockedBy); err != nil {
		t.Fatal(err)
	}
	source, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	var dialDisabled atomic.Bool
	var worker *sql.DB
	if err = source.Raw(func(raw any) error {
		cfg := raw.(*stdlib.Conn).Conn().Config()
		cfg.RuntimeParams["statement_timeout"] = "0"
		dial := cfg.DialFunc
		cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			if dialDisabled.Load() {
				return nil, errors.New("simulated lost cancel connection")
			}
			return dial(ctx, network, address)
		}
		worker = stdlib.OpenDB(*cfg)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	worker.SetMaxOpenConns(1)
	var pid int
	if err = worker.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	dialDisabled.Store(true)
	batch, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	type outcome struct {
		rows int64
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		n, err := (Store{DB: worker}).PruneRuntimeEvents(batch, time.Hour, 1000)
		done <- outcome{n, err}
	}()
	waiting := func() bool {
		t.Helper()
		var blocked bool
		if err := db.QueryRowContext(ctx, `SELECT $1::int=ANY(pg_blocking_pids($2))`, blockedBy, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		return blocked
	}
	for !waiting() {
		select {
		case result := <-done:
			t.Fatal("cleanup never reached the post-delete gate", result.err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	result := <-done
	if result.rows != 0 || result.err == nil {
		t.Fatal("unconfirmed batch counted", result)
	}
	until := time.Now().Add(time.Second)
	for waiting() {
		if time.Now().After(until) {
			t.Fatal("client returned but PostgreSQL still holds the batch and waits for the gate")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err = gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{1000, 1, 0} {
		if got, err := s.PruneRuntimeEvents(ctx, time.Hour, 1000); err != nil || got != want {
			t.Fatal("retry", got, want, err)
		}
	}
	if replay, fresh, err := s.Admit(ctx, request("busy")); err != nil || fresh || replay.ID != op.ID {
		t.Fatal("operation replay", err)
	}
}

// Observe the timeout from inside the DELETE and on the same connection
// after commit. The pooled session must retain its original setting.
func TestRuntimeRetentionServerDeadline(t *testing.T) {
	db, ctx := database(t)
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TABLE observed_timeouts(ms int);
 CREATE FUNCTION observe_timeout() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN INSERT INTO observed_timeouts SELECT setting::int FROM pg_settings WHERE name='statement_timeout'; RETURN NULL; END $$;
 CREATE TRIGGER observe_timeout AFTER DELETE ON outbox_events FOR EACH STATEMENT EXECUTE FUNCTION observe_timeout()`); err != nil {
		t.Fatal(err)
	}
	for _, original := range []int{0, 1000, 60000} {
		if _, err := db.ExecContext(ctx, `SELECT set_config('statement_timeout',$1::int::text,false)`, original); err != nil {
			t.Fatal(err)
		}
		batch, cancel := context.WithTimeout(ctx, 5*time.Second)
		n, err := (Store{DB: db}).PruneRuntimeEvents(batch, time.Hour, 1)
		cancel()
		if err != nil || n != 0 {
			t.Fatal("empty batch", err)
		}
		var during, after int
		if err = db.QueryRowContext(ctx, `DELETE FROM observed_timeouts RETURNING ms,(SELECT setting::int FROM pg_settings WHERE name='statement_timeout')`).Scan(&during, &after); err != nil {
			t.Fatal(err)
		}
		if after != original || during < 1 || during > 5000 || original == 1000 && during != 1000 {
			t.Fatal("timeout before, during, after", original, during, after)
		}
	}
}
