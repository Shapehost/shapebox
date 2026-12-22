package machines

import (
	"context"
	"database/sql"
	"strings"
)

// Include indirect reads by checkpointDeletedRead, loadCommand,
// restartPriorGeneration and enrollment.CheckpointHoldQueries. Keep this
// list static. Neither the scope nor the database supplies SQL identifiers.
const teardownInventoryTables = `
auth_users checkpoint_ordinary_resume_cleanups checkpoint_resume_attempts
checkpoint_resume_copy_releases checkpoint_resume_disposals disk_snapshots
machine_checkpoint_cold_recoveries machine_checkpoint_reservations
machine_checkpoints machine_command_receipts machine_deletions machine_incarnations
machine_reboot_collection_copy_releases machine_reboot_collections
machine_reboot_retirements machine_reservations machine_runtime_observations
machine_stops machines node_capacities node_qualification_anchors
node_qualifications nodes operations outbox_events publication_restore_references
snapshot_operations snapshot_publication_reservations snapshot_publication_tombstones
snapshot_reservations snapshot_restore_references snapshot_transfer_references`

func pinTeardownInventory(ctx context.Context, tx *sql.Tx, schema string) error {
	if schema == "" {
		return ErrConflict
	}
	// Explicitly place pg_temp last. Reject a pooled session pointing to
	// another installation instead of silently switching it to the pin.
	var path string
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.set_config('search_path',
 pg_catalog.quote_ident(n.nspname) || ', pg_temp', true)
 FROM pg_catalog.pg_namespace n
 WHERE n.nspname OPERATOR(pg_catalog.=) pg_catalog.current_schema()
 AND n.nspname::pg_catalog.text OPERATOR(pg_catalog.=) $1
 AND NOT pg_catalog.starts_with(n.nspname, 'pg_')`, schema).Scan(&path); err != nil {
		return err
	}
	// Hold ordinary reader locks through every projection, including the
	// optional branches. A missing table must never fall back to pg_temp.
	return lockTeardownTables(ctx, tx, schema, strings.Fields(teardownInventoryTables))
}

func lockTeardownTables(ctx context.Context, tx *sql.Tx, schema string, tables []string) error {
	if _, err := tx.ExecContext(ctx, "LOCK TABLE "+strings.Join(tables, ", ")+" IN ACCESS SHARE MODE"); err != nil {
		return err
	}
	var durable bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.count(*) = pg_catalog.cardinality($1::text[])
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname::text=$2 AND c.relname::text=ANY($1::text[])
 AND c.relkind='r' AND c.relpersistence='p'
 AND c.oid=pg_catalog.to_regclass(pg_catalog.quote_ident(c.relname))`, tables, schema).Scan(&durable); err != nil {
		return err
	}
	if !durable {
		return ErrConflict
	}
	return nil
}
