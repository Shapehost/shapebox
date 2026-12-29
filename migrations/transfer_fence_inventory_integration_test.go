//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
)

// This inventory tracks the durable suspend §5.1 inputs only.
// Every ordinary or partitioned table needs a classification, including
// tables with no FK. A later migration must revisit this list even when
// the only reference to a machine is inside a command or receipt.
type transferTable struct {
	lineage        string
	rebootFunction string
	events         int
}

func transferInventory(t *testing.T) map[string]transferTable {
	t.Helper()
	tables := map[string]transferTable{}
	add := func(lineage, fn string, events int, names string) {
		t.Helper()
		for _, name := range strings.Fields(names) {
			if _, ok := tables[name]; ok {
				t.Fatalf("duplicate transfer classification for %s", name)
			}
			tables[name] = transferTable{lineage, fn, events}
		}
	}
	// pg_trigger.tgtype bits for row-level BEFORE triggers.
	const (
		update       = 1 | 2 | 16
		insertUpdate = update | 4
		allWrites    = insertUpdate | 8
	)
	// Tables explicitly named by migration or table in the original §5.1.
	const machine = "reject_reboot_fenced_machine_write"
	add("fk", machine, update, "machines")
	add("fk", machine, insertUpdate, `
		machine_incarnations machine_checkpoints machine_stops machine_deletions machine_execs
		machine_files file_transfers desktop_sessions preview_routes terminal_sessions
		machine_checkpoint_cold_recoveries disk_snapshots snapshot_operations snapshot_publications
		exec_helper_retirements`)
	for _, name := range rebootFenceHistoryTables {
		// 0062 resolves this operation through an attempt or a lifecycle
		// operation, so a walk of foreign keys alone misses its grants.
		lineage := "fk"
		if name == "checkpoint_transition_execution_grants" {
			lineage = "operation"
		}
		add(lineage, "reject_reboot_fenced_history_write", allWrites, name)
	}
	add("fk", "reject_reboot_fenced_collection_run", allWrites, "snapshot_publication_collection_runs")
	add("fk", "reject_reboot_fenced_exec_job_write", allWrites, "machine_exec_jobs")
	add("fk", "reject_reboot_fenced_transition_cancellation", allWrites, "checkpoint_transition_cancellations")
	add("fk", "reject_reboot_fenced_snapshot_hold_write", allWrites, `
		snapshot_reservations snapshot_publication_reservations snapshot_transfer_references
		snapshot_publication_dispatch snapshot_publication_cancellations snapshot_restore_references
		publication_restore_references publication_restore_aborts`)
	add("fk", "", 0, "machine_command_receipts machine_reservations")

	// Beyond the original list. These are review groups, never exemptions.
	add("fk", machine, allWrites, "checkpoint_damage_fences")       // 0096
	add("fk", machine, allWrites, "checkpoint_cleanup_inspections") // 0117
	for table := range transferReviewWriters {
		lineage := "fk"
		if table == "session_record_tombstones" {
			lineage = "text"
		}
		add(lineage, "", 0, table)
	}
	add("other", "", 0, `
		audit_chain_head audit_events auth_bootstrap auth_oidc_changes auth_oidc_flows auth_oidc_identities
		auth_password_changes auth_sessions auth_users checkpoint_transition_policies
		checkpoint_transition_policy_revocations enrollment_ticket_cancellations enrollment_tickets
		exec_request_watermarks machine_templates node_artifact_policies node_ca_retired node_ca_rotation
		node_capacities node_certificate_recoveries node_certificate_recovery_cancellations node_certificates
		node_maintenance_transitions node_qualification_anchors node_qualification_tombstones node_qualifications
		node_recovery_epochs node_recovery_registrations node_revoke_checkpoint_holds node_rotation_receipts
		node_service_upgrades node_upgrade_heads node_upgrade_outcomes nodes operation_transitions operations
		outbox_events preview_customer_challenges preview_customer_proofs preview_customer_reservations
		preview_customer_sites preview_customer_withdrawals project_memberships project_quotas projects release_security_floor request_limit_cells
		request_limit_secret schema_migrations snapshot_publication_collector_reports
		snapshot_publication_credential_holders snapshot_publication_quotas`)
	return tables
}

// Walk references backwards from machines. UNION terminates for cyclic
// incarnation and checkpoint histories. Never follow a shared project or
// node outward to other machines. Catalog membership is not a decision
// about which side of a restore reference to fence.
const transferInventorySQL = `
WITH RECURSIVE tables AS (
 SELECT oid,relname FROM pg_class
 WHERE relnamespace=current_schema()::regnamespace AND relkind IN ('r','p')
), lineage(oid) AS (
 SELECT oid FROM tables WHERE relname='machines'
 UNION
 SELECT fk.conrelid FROM pg_constraint fk JOIN lineage l ON fk.confrelid=l.oid
 JOIN tables child ON child.oid=fk.conrelid WHERE fk.contype='f'
), guards AS (
 SELECT g.tgrelid,p.proname,g.tgtype,
  g.tgenabled IN ('O','A') AND g.tgqual IS NULL AND g.tgattr=''::int2vector
  AND p.pronamespace=current_schema()::regnamespace AS enabled
 FROM pg_trigger g JOIN pg_proc p ON p.oid=g.tgfoid
 WHERE NOT g.tgisinternal AND starts_with(p.proname,'reject_reboot_fenced_')
)
SELECT t.relname, CASE
 WHEN l.oid IS NOT NULL THEN 'fk'
 WHEN EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid=t.oid AND a.attnum>0 AND NOT a.attisdropped
              AND a.attname ~ '(^|_)(machine|checkpoint|snapshot|publication)_id$') THEN 'text'
 WHEN g.proname='reject_reboot_fenced_history_write' AND EXISTS (
  SELECT FROM pg_constraint fk JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=ANY(fk.conkey)
  WHERE fk.conrelid=t.oid AND fk.contype='f' AND fk.confrelid='operations'::regclass
   AND a.attname='operation_id') THEN 'operation'
 ELSE 'other' END,
 COALESCE(g.proname,''), COALESCE(g.tgtype,0), COALESCE(g.enabled,true)
FROM tables t LEFT JOIN lineage l ON l.oid=t.oid LEFT JOIN guards g ON g.tgrelid=t.oid
ORDER BY t.relname`

func transferInventoryDrift(t *testing.T, ctx context.Context, tx *sql.Tx) []string {
	t.Helper()
	want := transferInventory(t)
	rows, err := tx.QueryContext(ctx, transferInventorySQL)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var drift []string
	for rows.Next() {
		var name string
		var got transferTable
		var enabled bool
		if err := rows.Scan(&name, &got.lineage, &got.rebootFunction, &got.events, &enabled); err != nil {
			t.Fatal(err)
		}
		if expected, ok := want[name]; !ok || !enabled || got != expected {
			t.Logf("%s expected %+v, got %+v enabled=%t", name, expected, got, enabled)
			drift = append(drift, name)
		}
		delete(want, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for missing := range want {
		drift = append(drift, missing)
	}
	slices.Sort(drift)
	return drift
}

// A delete trigger on a child fires during login when newSessionAt prunes
// auth_sessions. These writes do not appear in the Go SQL literal scan.
func transferDeleteCascades(t *testing.T, ctx context.Context, tx *sql.Tx) []string {
	t.Helper()
	rows, err := tx.QueryContext(ctx, `
 SELECT child.relname, a.attname, parent.relname
 FROM pg_constraint fk JOIN pg_class child ON child.oid=fk.conrelid
 JOIN pg_class parent ON parent.oid=fk.confrelid
 JOIN pg_attribute a ON a.attrelid=child.oid AND a.attnum=ANY(fk.conkey)
 WHERE fk.contype='f' AND fk.confdeltype='c' AND child.relnamespace=current_schema()::regnamespace
 ORDER BY child.relname COLLATE "C", a.attname COLLATE "C", parent.relname COLLATE "C"`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var table, column, parent string
		if err := rows.Scan(&table, &column, &parent); err != nil {
			t.Fatal(err)
		}
		if _, tracked := transferReviewWriters[table]; tracked {
			out = append(out, table+"."+column+"->"+parent)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Compare the source inventory with the independently enumerated §5.1
// catalog classes, including both tables without reboot triggers.
func TestTransferFenceWriterCoverage(t *testing.T) {
	tables := transferInventory(t)
	for name, spec := range tables {
		_, initial := transferInitialWriters[name]
		_, review := transferReviewWriters[name]
		wantInitial := spec.rebootFunction != "" || name == "machine_command_receipts" || name == "machine_reservations"
		if initial != wantInitial || review != (spec.lineage != "other" && !wantInitial) {
			t.Errorf("review writer coverage for %s: initial=%t review=%t", name, initial, review)
		}
	}
	for name := range transferInitialWriters {
		if _, ok := tables[name]; !ok {
			t.Errorf("unknown initial writer table %s", name)
		}
	}
}

// These application writes fall outside the existing reboot trigger masks.
// A future transfer fence must address them explicitly. Each upsert can
// perform either event even when the current fixture takes only one path.
func TestTransferFenceWriterEvents(t *testing.T) {
	tables := transferInventory(t)
	bits := map[rune]int{'I': 4, 'D': 8, 'U': 16}
	var uncovered []string
	for table, sites := range transferSQLWriters(t) {
		if _, ok := transferInitialWriters[table]; !ok {
			continue
		}
		missing := map[rune]bool{}
		for _, site := range sites {
			verb, _, _ := strings.Cut(site, ":")
			for _, event := range verb {
				bit := bits[event]
				if tables[table].events&bit == 0 {
					missing[event] = true
				}
			}
		}
		for event := range missing {
			uncovered = append(uncovered, table+"."+string(event))
		}
	}
	slices.Sort(uncovered)
	want := []string{
		"desktop_sessions.D", "file_transfers.D", "machine_command_receipts.I", "machine_execs.D",
		"machine_reservations.I", "machine_reservations.U", "machines.I", "preview_routes.D", "terminal_sessions.D",
	}
	if !slices.Equal(uncovered, want) {
		t.Fatalf("review writer events outside reboot masks: got %v, want %v", uncovered, want)
	}
}

func TestTransferFenceInventory(t *testing.T) {
	db, ctx := testDatabase(t)
	if err := apply(ctx, db, migrationPlan()); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if drift := transferInventoryDrift(t, ctx, tx); len(drift) > 0 {
		t.Fatalf("review transfer fence inventory for %v", drift)
	}

	cascades := []string{"machine_activity_reporters.auth_session_id->auth_sessions", "machine_keepalive_leases.auth_session_id->auth_sessions"}
	if got := transferDeleteCascades(t, ctx, tx); !slices.Equal(got, cascades) {
		t.Fatalf("review transfer cleanup cascades: got %v, want %v", got, cascades)
	}

	// In the disposable schema only, prove the guard detects a new
	// indirect table, changed lineage, missing cascade and disabled trigger.
	if _, err := tx.ExecContext(ctx, `
	 CREATE TABLE new_lineage (parent text REFERENCES checkpoint_resume_attempts(operation_id));
	 ALTER TABLE machine_templates ADD COLUMN copy_machine_id text;
	 ALTER TABLE machine_activity_reporters DROP CONSTRAINT machine_activity_reporters_auth_session_id_fkey;
	 ALTER TABLE checkpoint_damage_fences DISABLE TRIGGER reboot_fence_checkpoint_damage_fences`); err != nil {
		t.Fatal(err)
	}
	if got := transferDeleteCascades(t, ctx, tx); !slices.Equal(got, cascades[1:]) {
		t.Fatalf("cascade mutation returned %v", got)
	}
	want := []string{"checkpoint_damage_fences", "machine_templates", "new_lineage"}
	if drift := transferInventoryDrift(t, ctx, tx); !slices.Equal(drift, want) {
		t.Fatalf("catalog mutation returned %v, want %v", drift, want)
	}
}
