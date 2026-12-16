package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Reject malformed authority before either entry point requests a SQL
// connection. Only the complete chain and fresh challenges can verify it.
func (a teardownAssignmentAuthority) validForRead() bool {
	pin := a.Retained
	return pin.WithinReviewLimit() && pin.Hash != [32]byte{} && reviewIdentity.MatchString(pin.NodeID) &&
		commandHash.MatchString(pin.InstallPlanSHA256) && commandHash.MatchString(pin.GenerationSHA256) &&
		a.Fetch != nil && len(a.Witness) == ed25519.PublicKeySize && [32]byte(a.Witness) != [32]byte{}
}

// Private assignment comparison only. The dedicated reader must have no
// audit write access. All SQL ends before the independent witness is called.
// Neither the database head nor matching observations establish freshness.
func (s *Store) readTeardownAssignments(ctx context.Context, actor, expectedSchema string, authority teardownAssignmentAuthority) (verifiedAssignmentHead, error) {
	return s.readTeardownAssignmentsWithRefresh(ctx, actor, expectedSchema, authority, nil, nil)
}

// Keep the four preflighted relations bound until this snapshot ends.
// LOCK TABLE would require table-level grants on auth_users and
// node_capacities. A zero-row projection takes ACCESS SHARE locks using
// only the columns already granted to the reader. Check each resolved OID
// against the expected permanent table after acquiring those locks.
func pinTeardownAssignmentTables(ctx context.Context, tx *sql.Tx, schema string) error {
	if _, err := tx.ExecContext(ctx, `SELECT a.id,c.node_id,o.operation_id,d.operation_id
 FROM auth_users a, node_capacities c, outbox_events o, machine_deletions d LIMIT 0`); err != nil {
		return err
	}
	var pinned bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.count(*)=4
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname::text=$1 AND c.relkind='r' AND c.relpersistence='p'
 AND c.relname IN ('auth_users','node_capacities','outbox_events','machine_deletions')
 AND c.oid=pg_catalog.to_regclass(pg_catalog.quote_ident(c.relname))`, schema).Scan(&pinned); err != nil {
		return err
	}
	if !pinned {
		return ErrConflict
	}
	return nil
}

// Finish all external review before taking the second snapshot. An audit
// append during that review invalidates the signed head even if unrelated
// to this node. No database transaction is held across the callback.
func (s *Store) readTeardownAssignmentsWithRefresh(ctx context.Context, actor, expectedSchema string, authority teardownAssignmentAuthority, refresh func(context.Context) error, successor *approvedTeardownExport) (verifiedAssignmentHead, error) {
	var zero verifiedAssignmentHead
	pin := authority.Retained
	if ctx == nil || assignmentReviewExpired(ctx) || expectedSchema == "" || s == nil || s.db == nil || !reviewIdentity.MatchString(actor) || !authority.validForRead() {
		return zero, ErrConflict
	}
	if !teardownRequesterMatches(ctx, actor) {
		return zero, ErrUnauthorized
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	authority.Witness = bytes.Clone(authority.Witness)
	type snapshot struct {
		history []audit.Row
		records teardownAssignmentRecords
	}
	read := func() (*snapshot, error) {
		if assignmentReviewExpired(ctx) {
			return nil, ErrConflict
		}
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		// Require all four base relations in the independently expected
		// schema. A fallback through pg_temp must never supply a missing table.
		if assignmentReviewExpired(ctx) {
			return nil, ErrConflict
		}
		var path string
		if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.set_config('search_path',
 pg_catalog.quote_ident(n.nspname) || ', pg_temp', true)
 FROM pg_catalog.pg_namespace n
 WHERE n.nspname OPERATOR(pg_catalog.=) pg_catalog.current_schema()
 AND n.nspname::pg_catalog.text OPERATOR(pg_catalog.=) $1
 AND NOT pg_catalog.starts_with(n.nspname, 'pg_')
 AND (SELECT pg_catalog.count(*) FROM pg_catalog.pg_class c
 WHERE c.relnamespace OPERATOR(pg_catalog.=) n.oid AND c.relkind='r' AND c.relpersistence='p'
 AND c.relname IN ('auth_users','node_capacities','outbox_events','machine_deletions'))=4`, expectedSchema).Scan(&path); err != nil {
			return nil, err
		}
		// Fail closed on any policy that could filter the reviewed inputs.
		if _, err := tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
			return nil, err
		}
		if assignmentReviewExpired(ctx) {
			return nil, ErrConflict
		}
		if err := pinTeardownAssignmentTables(ctx, tx, expectedSchema); err != nil {
			return nil, err
		}
		var admin, cordoned bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL),
 EXISTS(SELECT FROM node_capacities WHERE node_id=$2 AND maintenance AND NOT drain_only)`, actor, pin.NodeID).Scan(&admin, &cordoned)
		if err != nil {
			return nil, err
		}
		if !admin {
			return nil, ErrUnauthorized
		}
		if !cordoned {
			return nil, ErrConflict
		}
		rows, err := audit.ReadAssignmentRows(ctx, tx, expectedSchema, pin.Seq, pin.Hash)
		if err != nil {
			return nil, err
		}
		if successor != nil {
			if !successor.matches(rows) {
				return nil, ErrConflict
			}
			if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL)", successor.pins.SecondAdmin).Scan(&admin); err != nil {
				return nil, err
			}
			if !admin {
				return nil, ErrUnauthorized
			}
		}
		records, err := readAssignmentPreimages(ctx, tx, pin.NodeID, rows)
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		if assignmentReviewExpired(ctx) {
			return nil, ErrConflict
		}
		return &snapshot{rows, records}, nil
	}
	before, err := read()
	if err != nil {
		return zero, err
	}
	head, err := authority.verify(ctx, before.history, before.records)
	if err != nil || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	if refresh != nil {
		if err := refresh(ctx); err != nil {
			return zero, err
		}
	}
	after, err := read()
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(before, after) || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	return head, nil
}

// Select operation IDs from audit admissions and node completions, never
// from the inventory projection. A missing, duplicate or oversized preimage
// fails the entire review. Keep delete and command bytes below 16 MiB total.
func readAssignmentPreimages(ctx context.Context, tx *sql.Tx, node string, history []audit.Row) (teardownAssignmentRecords, error) {
	var zero teardownAssignmentRecords
	machines := map[string]bool{}
	var commands, deletes []string
	for _, r := range history {
		if assignmentReviewExpired(ctx) {
			return zero, ErrConflict
		}
		if r.Action == "machine.delete" && r.Outcome == "succeeded" && r.ActorKind == "node" && r.ActorID == node {
			machines[r.TargetID] = true
			deletes = append(deletes, r.OperationID)
		}
	}
	if len(deletes) == 0 || len(deletes) > 1024 {
		return zero, ErrConflict
	}
	for _, r := range history {
		if assignmentReviewExpired(ctx) {
			return zero, ErrConflict
		}
		if machines[r.TargetID] && r.Outcome == "accepted" && (r.Action == "machine.create" || r.Action == "machine.start") {
			commands = append(commands, r.OperationID)
		}
	}
	if assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT false,operation_id,
 CASE WHEN octet_length(payload::text)<=65536 THEN payload::text END
 FROM outbox_events WHERE event_type='operation.requested' AND operation_revision=0 AND operation_id=ANY($1::text[])
 UNION ALL SELECT true,operation_id,
 CASE WHEN octet_length(runtime_receipt::text)<=65536 THEN runtime_receipt::text END
 FROM machine_deletions WHERE node_id=$3 AND completed_at IS NOT NULL AND operation_id=ANY($2::text[])`, commands, deletes, node)
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	out := teardownAssignmentRecords{Commands: map[string][]byte{}, Deletes: map[string][]byte{}}
	left := 16 << 20
	for rows.Next() {
		if assignmentReviewExpired(ctx) {
			return zero, ErrConflict
		}
		var deletion bool
		var operation string
		var raw []byte
		if err := rows.Scan(&deletion, &operation, &raw); err != nil {
			return zero, err
		}
		dst := out.Commands
		if deletion {
			dst = out.Deletes
		}
		if !commandID.MatchString(operation) || dst[operation] != nil || len(raw) == 0 || len(raw) > left {
			return zero, ErrConflict
		}
		dst[operation] = raw
		left -= len(raw)
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	if assignmentReviewExpired(ctx) || len(out.Commands) != len(commands) || len(out.Deletes) != len(deletes) {
		return zero, ErrConflict
	}
	return out, nil
}
