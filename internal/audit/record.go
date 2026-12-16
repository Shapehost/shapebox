package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Recorder appends events. The zero Recorder sets no head lock timeout: a
// waiter waits as for any other row lock, bounded only by its context and
// the server's statement_timeout. The design proposes 2 s, but the timeout
// belongs to the fail-closed decision, human question Q11, so the product
// sets none unless the operator configures audit_head_lock_timeout_ms.
type Recorder struct {
	// LockTimeout bounds the wait for the chain head. On timeout the
	// action's transaction rolls back and ErrHeadBusy is returned.
	LockTimeout time.Duration
	// Schema holds audit_events and audit_chain_head. Every statement names
	// them qualified by it, so neither a temporary table of the same name
	// nor a search_path set later in a pooled session can take the writes
	// (SEC-91). The control plane sets it from SessionSchema at start. When
	// empty, each transaction uses its own current schema and refuses a
	// temporary one (ErrSchema); that suits a fresh, single-purpose
	// connection, not a long-lived pool.
	Schema string
}

var configured atomic.Pointer[Recorder]

// Configure sets the Recorder RecordAndCommit uses. The control plane calls
// it once at start-up.
func Configure(r Recorder) { configured.Store(&r) }

func current() Recorder {
	if r := configured.Load(); r != nil {
		return *r
	}
	return Recorder{}
}

// RecordAndCommit appends events with the configured Recorder and commits tx.
func RecordAndCommit(ctx context.Context, tx *sql.Tx, events ...Event) error {
	return current().RecordAndCommit(ctx, tx, events...)
}

// RecordAndCommit appends every event of one action under a single chain
// head acquisition and commits tx (design §4.1). It is the last call on tx:
// no caller can run a statement, take a lock or make a network call while
// it holds the head, so the lock order is always "action locks, then head".
// Deferred constraints are checked before the head is taken, so the commit
// itself waits on no row lock while it holds the head.
//
// It refuses a transaction that is not READ COMMITTED (ErrIsolation), a
// second acquisition in one transaction (ErrHeadHeld) and an event the
// registry refuses (ErrInvalidEvent). On any error tx is rolled back, so the
// action never commits without its events.
func (r Recorder) RecordAndCommit(ctx context.Context, tx *sql.Tx, events ...Event) (err error) {
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if len(events) == 0 {
		return fmt.Errorf("%w: no events", ErrInvalidEvent)
	}
	var bounded bool
	rows := make([]Row, len(events))
	for i, e := range events {
		bounded = bounded || e.window != nil
		e = e.fill(ctx)
		spec, e2 := validate(e)
		if e2 != nil {
			return e2
		}
		details, e2 := canonicalDetails(e.Details)
		if e2 != nil || len(details) > 2048 {
			return fmt.Errorf("%w: %s details", ErrInvalidEvent, e.Action)
		}
		var id [16]byte
		if _, e2 = rand.Read(id[:]); e2 != nil {
			return e2
		}
		fp := e.NodeCertFingerprint
		if fp == nil {
			fp = []byte{}
		}
		rows[i] = Row{EventID: hex.EncodeToString(id[:]), Schema: Schema, ActorKind: string(e.ActorKind), ActorID: e.ActorID, AuthnMethod: string(e.AuthnMethod), AuthSessionID: e.AuthSessionID, NodeCertFingerprint: fp, PlatformAdmin: e.PlatformAdmin, Action: e.Action, Outcome: string(e.Outcome), ReasonCode: e.ReasonCode, ProjectID: e.ProjectID, TargetKind: spec.TargetKind, TargetID: e.TargetID, OperationID: e.OperationID, RequestID: e.RequestID, Details: details}
	}
	var isolation, held string
	if err = tx.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('transaction_isolation'),coalesce(pg_catalog.current_setting('shapebox.audit_head',true),'')`).Scan(&isolation, &held); err != nil {
		return err
	}
	if isolation != "read committed" {
		return ErrIsolation
	}
	if held != "" {
		return ErrHeadHeld
	}
	// Every function this writer calls is named in pg_catalog, so an
	// injected search_path that lists a schema the session may create in
	// before pg_catalog cannot put its own clock_timestamp, set_config or
	// current_setting in their place (SEC-91).
	schema := r.Schema
	if schema == "" {
		var temp bool
		switch err = tx.QueryRowContext(ctx, schemaQuery).Scan(&schema, &temp); {
		case errors.Is(err, sql.ErrNoRows), err == nil && temp:
			return ErrSchema
		case err != nil:
			return err
		}
	}
	t := tablesIn(schema)
	if _, err = tx.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return err
	}
	if r.LockTimeout > 0 {
		_, err = tx.ExecContext(ctx, `SELECT pg_catalog.set_config('shapebox.audit_head','held',true),pg_catalog.set_config('lock_timeout',$1,true)`, strconv.FormatInt(max(r.LockTimeout.Milliseconds(), 1), 10)+"ms")
	} else {
		_, err = tx.ExecContext(ctx, `SELECT pg_catalog.set_config('shapebox.audit_head','held',true)`)
	}
	if err != nil {
		return err
	}
	var seq int64
	var prev []byte
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT seq,row_hash,pg_catalog.clock_timestamp() FROM `+t.head+` FOR UPDATE`).Scan(&seq, &prev, &now); err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "55P03" {
			return ErrHeadBusy
		}
		return err
	}
	for _, event := range events {
		if h := event.expected; h != nil && (h.schema != schema || h.seq != seq || !bytes.Equal(h.hash[:], prev)) {
			return ErrHeadChanged
		}
	}
	now = now.Truncate(time.Microsecond).UTC()
	for i := range rows {
		seq++
		rows[i].Seq, rows[i].OccurredAt, rows[i].PrevHash = seq, now, prev
		rows[i].RowHash = Hash(rows[i], prev)
		x := rows[i]
		if _, err = tx.ExecContext(ctx, t.insert,
			x.Seq, x.EventID, x.Schema, x.OccurredAt, x.ActorKind, x.ActorID, x.AuthnMethod, x.AuthSessionID, x.NodeCertFingerprint, x.PlatformAdmin, x.Action, x.Outcome, x.ReasonCode, x.ProjectID, x.TargetKind, x.TargetID, x.OperationID, x.RequestID, string(x.Details), x.PrevHash, x.RowHash); err != nil {
			return err
		}
		prev = x.RowHash
	}
	update := `UPDATE ` + t.head + ` SET seq=$1,row_hash=$2`
	if bounded {
		// The SELECT FOR UPDATE projection can run before waiting on a
		// concurrent recorder. Sample again after that wait and all inserts.
		var checked time.Time
		if err = tx.QueryRowContext(ctx, update+` RETURNING pg_catalog.clock_timestamp()`, seq, prev).Scan(&checked); err != nil {
			return err
		}
		for _, event := range events {
			if w := event.window; w != nil && (checked.Before(w.start) || !checked.Before(w.end)) {
				return ErrCommitWindow
			}
		}
	} else if _, err = tx.ExecContext(ctx, update, seq, prev); err != nil {
		return err
	}
	return tx.Commit()
}
