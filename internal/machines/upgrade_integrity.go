package machines

import (
	"context"
	"database/sql"
)

// checkUpgradeIntegrity checks migration 0099's user triggers in the caller's
// snapshot. Require the exact event masks and the visible tables in the
// selected schema, including the deferred constraint on a complete append.
// This checks catalog metadata only. It cannot authenticate function bodies
// or replace the independent issuer checkpoint.
func checkUpgradeIntegrity(ctx context.Context, tx *sql.Tx) error {
	// pg_trigger.tgtype bits: ROW=1, BEFORE=2, INSERT=4, DELETE=8,
	// UPDATE=16, TRUNCATE=32. A column list or WHEN can narrow the guard.
	// The three check functions resolve unqualified relations. Require the
	// exact schema pin captured by migration 0099, with pg_temp last.
	const query = `WITH required(rel, trig, fn, mask, deferred_check) AS (VALUES
 ('node_service_upgrades','node_service_upgrades_immutable','refuse_node_upgrade_history_change',2|8|16|32,false),
 ('node_upgrade_heads','node_upgrade_heads_retained','refuse_node_upgrade_history_change',2|8|32,false),
 ('node_upgrade_outcomes','node_upgrade_outcomes_retained','refuse_node_upgrade_history_change',2|8|32,false),
 ('node_upgrade_heads','node_upgrade_head_advance','check_node_upgrade_head',1|2|4|16,false),
 ('node_service_upgrades','node_upgrade_complete_append','check_node_upgrade_append',1|4,true),
 ('node_upgrade_outcomes','node_upgrade_outcome_transition','check_node_upgrade_outcome',1|2|4|16,false)
)
SELECT pg_catalog.current_setting('session_replication_role') <> 'replica' AND NOT EXISTS (
 SELECT 1 FROM required r WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  JOIN pg_catalog.pg_trigger t ON t.tgrelid=c.oid
  JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
  WHERE n.nspname=pg_catalog.current_schema()
    AND c.relname=r.rel::name AND c.relkind='r' AND pg_catalog.pg_table_is_visible(c.oid)
    AND t.tgname=r.trig::name AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
    AND t.tgtype=r.mask AND t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
    AND (t.tgconstraint<>0)=r.deferred_check
    AND t.tgdeferrable=r.deferred_check AND t.tginitdeferred=r.deferred_check
    AND p.pronamespace=c.relnamespace AND p.proname=r.fn::name
    AND (r.fn='refuse_node_upgrade_history_change' OR
         ('search_path=' || pg_catalog.quote_ident(n.nspname) || ', pg_temp')=ANY(p.proconfig))
 ))`
	var ok bool
	if err := tx.QueryRowContext(ctx, query).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	return nil
}
