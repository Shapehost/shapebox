//go:build integration

// Package qualificationtest builds node_qualifications fixtures for the
// PostgreSQL integration suites under migration 0072's update guard
// (docs/qualification-anchor-retention.md §2.5). The guard refuses every
// UPDATE of a row except the product's two transitions (accept a pending
// row, retire a row, each at the current time), so a fixture never rewrites
// a row in place:
//
//   - Requalify gives a node a new current qualification, as the next
//     accepted challenge would: a new accepted row, then the nodes pointer.
//     It uses only INSERT and the nodes UPDATE, which 0072 does not guard.
//   - Age moves rows back in time by one amount. The product reads only
//     clock_timestamp(), so a retention simulation cannot wait days; this is
//     the one fixture pattern that needs the guard off. It uses the tables'
//     owner's ALTER TABLE ... DISABLE TRIGGER (outside every guard by design,
//     §2.5 "Guard scope"), for the one guard only and only inside its own
//     statement's transaction, and checks the guard is enabled again before
//     it returns. It shifts every timestamp of a row by the same amount and
//     changes nothing else.
//
// The package builds only with the integration tag, so no product binary can
// link it: a product import fails the build ("build constraints exclude all
// Go files").
package qualificationtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UpdateGuard is 0072's trigger on node_qualifications.
const UpdateGuard = "node_qualification_update_guard"

// Requalification is a node's next accepted qualification. Each field is a
// SQL expression over the node's current row (alias q); an empty field keeps
// the current row's value. Args are $2, $3, ... ($1 is the node ID).
type Requalification struct {
	ID            string // the new challenge ID, for a receipt that names it; default a random one
	Generation    string // default q.generation_sha256
	Receipt       string // default q.receipt
	ReceiptSHA256 string // default q.receipt_sha256
	AcceptedAt    string // default clock_timestamp()
	ValidUntil    string // default accepted_at + 15 minutes
	Args          []any
}

// Requalify inserts a new accepted row for node, built from its current row
// with r applied, and points the node at it (qualification_id and
// qualification_valid_until), in one transaction. The new row has a fresh
// challenge ID and request key, the current row's epoch, an issue time 16 s
// before its acceptance and the 5-minute challenge window. The old row stays
// as history. It returns the new row's ID.
func Requalify(ctx context.Context, db *sql.DB, node string, r Requalification) (string, error) {
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	valid := or(r.ValidUntil, "t.accepted+interval '15 minutes'")
	key := "replace(gen_random_uuid()::text,'-','')"
	if r.ID != "" {
		if len(r.ID) != 32 || strings.Trim(r.ID, "0123456789abcdef") != "" {
			return "", fmt.Errorf("qualificationtest: challenge ID %q is not 32 hex", r.ID)
		}
		key = "'" + r.ID + "'"
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var id string
	e = tx.QueryRowContext(ctx, fmt.Sprintf(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT k.id,q.node_id,k.id,q.epoch,%s,t.accepted-interval '16 seconds',t.accepted-interval '16 seconds'+interval '5 minutes',%s,%s,t.accepted,%s
 FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id AND q.node_id=n.id,
 LATERAL (SELECT (%s)::timestamptz AS accepted) t,
 LATERAL (SELECT %s AS id) k
 WHERE n.id=$1 RETURNING id`, or(r.Generation, "q.generation_sha256"), or(r.ReceiptSHA256, "q.receipt_sha256"), or(r.Receipt, "q.receipt"), valid, or(r.AcceptedAt, "clock_timestamp()"), key), append([]any{node}, r.Args...)...).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		return "", fmt.Errorf("qualificationtest: node %s has no current qualification", node)
	}
	if e != nil {
		return "", e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE nodes n SET qualification_id=q.id,qualification_valid_until=q.valid_until FROM node_qualifications q WHERE n.id=$1 AND q.id=$2`, node, id); e != nil {
		return "", e
	}
	return id, tx.Commit()
}

// Execer is *sql.DB or *sql.Tx.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Age moves the node_qualifications rows that match where back by d: their
// issued_at, expires_at, accepted_at, valid_until and retired_at, all by d
// (a NULL stays NULL). where is a SQL condition; its arguments are $2, $3,
// ... ($1 is d in seconds). Pass a *sql.DB to run in a transaction of its
// own, or a *sql.Tx (a test hook inside a product transaction) to run in it.
// It returns the number of rows moved.
func Age(ctx context.Context, x Execer, d time.Duration, where string, args ...any) (int64, error) {
	if db, ok := x.(*sql.DB); ok {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			return 0, e
		}
		defer tx.Rollback()
		n, e := Age(ctx, tx, d, where, args...)
		if e != nil {
			return 0, e
		}
		return n, tx.Commit()
	}
	if _, e := x.ExecContext(ctx, `ALTER TABLE node_qualifications DISABLE TRIGGER node_qualification_update_guard`); e != nil {
		return 0, e
	}
	result, e := x.ExecContext(ctx, `UPDATE node_qualifications SET issued_at=issued_at-$1::double precision*interval '1 second',expires_at=expires_at-$1::double precision*interval '1 second',accepted_at=accepted_at-$1::double precision*interval '1 second',valid_until=valid_until-$1::double precision*interval '1 second',retired_at=retired_at-$1::double precision*interval '1 second' WHERE `+where, append([]any{d.Seconds()}, args...)...)
	if e != nil {
		return 0, e
	}
	if _, e = x.ExecContext(ctx, `ALTER TABLE node_qualifications ENABLE TRIGGER node_qualification_update_guard`); e != nil {
		return 0, e
	}
	var enabled string
	if e = x.QueryRowContext(ctx, `SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='node_qualifications'::regclass AND tgname='node_qualification_update_guard'`).Scan(&enabled); e != nil {
		return 0, e
	}
	if enabled != "O" {
		return 0, fmt.Errorf("qualificationtest: %s left in state %q", UpdateGuard, enabled)
	}
	return result.RowsAffected()
}
