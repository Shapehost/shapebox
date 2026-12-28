//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// rebootFenceHistoryTables are the machine-scoped tables from 0048-0059 that
// migration 62 fences. Each is seeded for a fenced and an unfenced machine.
var rebootFenceHistoryTables = []string{
	"checkpoint_resume_attempts", "checkpoint_resume_retirements", "checkpoint_resume_retirement_executions",
	"checkpoint_resume_disposals", "checkpoint_resume_disposal_executions", "checkpoint_resume_copy_releases",
	"checkpoint_transition_preparations", "checkpoint_transition_preparation_acceptances", "checkpoint_transition_attempts",
	"checkpoint_transition_lifecycle", "checkpoint_transition_execution_grants", "checkpoint_transition_owner_observations",
	"checkpoint_ordinary_resume_recoveries", "checkpoint_ordinary_recovery_grants", "checkpoint_ordinary_recovery_repairs",
	"checkpoint_ordinary_repair_grants", "checkpoint_ordinary_resume_disposals", "checkpoint_ordinary_disposal_grants",
	"checkpoint_ordinary_disposal_repairs", "checkpoint_ordinary_resume_cleanups", "checkpoint_ordinary_cleanup_grants",
	"checkpoint_ordinary_cleanup_repairs", "snapshot_publication_tombstones", "snapshot_publication_collection_assignments",
}

// Tables added after 0047 that carry no machine lineage: transition policy
// approval is pool scoped, and enrollment/maintenance records are node scoped.
// A typed reboot recovery table added later is classified here with its reason.
var rebootFenceExemptTables = map[string]string{
	// 0099 tracks one node installation and its executable. No row
	// authorizes machine restart, moves a checkpoint or releases a hold.
	"node_upgrade_heads":                       "installation-specific issuer prefix, no machine lineage",
	"node_service_upgrades":                    "node executable authorization, no machine lineage",
	"node_upgrade_outcomes":                    "node authorization status and receipt, no machine lineage",
	"checkpoint_transition_policies":           "pool-scoped approval; no machine lineage",
	"checkpoint_transition_policy_revocations": "pool-scoped approval; no machine lineage",
	"enrollment_ticket_cancellations":          "node enrollment; no machine lineage",
	"node_maintenance_transitions":             "node drain mode; no machine lineage",
	// Typed reboot storage collection (0063) runs only on a fenced,
	// reboot-retired machine and records its authority and releases here.
	// 0067 adds no table: a row may instead name the accepted ordinary
	// cleanup of a deleted, fully released machine that was never fenced
	// (a cleaned owner), which owns no reservation and no runtime to fence.
	// 0086 adds no table either: a row may name the completed deletion of
	// a deleted, released machine that was never fenced (a deleted owner).
	"machine_reboot_collections":              "typed collection of a reboot-retired machine (requires the fence), of a cleaned ordinary owner (0067: accepted cleanup, machine deleted and released, never fenced) or of a deleted owner (0086: completed deletion, machine deleted and released, never fenced)",
	"machine_reboot_collection_repairs":       "administrator repair of a typed reboot collection; requires the fence",
	"machine_reboot_collection_grants":        "helper grants of a typed reboot collection; requires the fence",
	"machine_reboot_collection_copy_releases": "resume copies released by a typed reboot collection; requires the fence",
	// Publication collection plans and progress (0064) carry their own fence
	// trigger, resolving the tombstone lineage like the generic one.
	"snapshot_publication_collection_runs": "plan and progress of a started publication collection; own reboot fence trigger",
	// Shared request-rate budgets (0065) are keyed by digests of addresses,
	// accounts and users, never by a machine.
	"request_limit_cells":  "shared request-rate budget cells; no machine lineage",
	"request_limit_secret": "shared request-rate digest key; no machine lineage",
	// Long-running guest exec jobs (0066) are keyed by machine_id directly.
	"machine_exec_jobs": "long-running guest exec jobs of one machine; own reboot fence trigger",
	// Transition cancellations (0068) resolve the canceled attempt's machine
	// like the generic history fence.
	"checkpoint_transition_cancellations": "cancellation of an admitted, never-authorized transition attempt; own reboot fence trigger",
	// Qualification tombstones (0069) are body-less records of pruned
	// node_qualifications rows: node scoped, like the rows they replace.
	"node_qualification_tombstones": "pruned node qualification challenges; node scoped, no machine lineage",
	// Publication journal retention (0070). A retirement confirms an already
	// settled outcome so the node can free its journal record; it changes no
	// outcome, hold or charge, and the receipts it binds (0022/0023) are not
	// fenced either. Tombstones and collection stay fenced as before.
	"snapshot_publication_journal_retirements":   "node journal retirement of a settled publication; changes no outcome, hold or charge",
	"snapshot_publication_cancellation_refusals": "typed node refusal of a cancellation; evidence only, grants and changes nothing",
	"snapshot_publication_collector_reports":     "destination identity a collector last reported; node scoped, no machine lineage",
	// Qualification anchors (0071) are the body-less ledger of compacted
	// generation anchors: node scoped, like the tombstones they point to.
	"node_qualification_anchors": "compacted generation anchors; node scoped, no machine lineage",
	// Certificate recovery cancellations (INS-08) audit administrator
	// cancellation of a node's recovery ticket: node scoped.
	"node_certificate_recovery_cancellations": "cancelled node certificate recovery tickets; node scoped, no machine lineage",
	// Resume failure causes (0074, CKP-12) are a node's typed diagnostic of
	// its own failed attempt. The only writer goes through checkpointNode,
	// which already refuses a reboot-fenced machine.
	"checkpoint_resume_failures": "typed diagnostic cause of a failed resume attempt; evidence only, grants and changes nothing",
	// Damage probes and diagnoses (0093, CKP-10 S1) are a node's read-only
	// diagnosis of its own pre-claim resume's checkpoint. Both writers go
	// through checkpointNode, which refuses a reboot-fenced machine.
	"checkpoint_damage_probes":    "pending read-only damage probe challenge; grants only an observation, changes nothing",
	"checkpoint_damage_diagnoses": "read-only damage diagnosis of a checkpoint; evidence only, grants and changes nothing",
	// R4 residue disposals (0094, CKP-105 S5b) are the platform operator's
	// admission and the node's receipt. The admission calls rebootUnfenced
	// and every node writer goes through checkpointNode, which refuses a
	// reboot-fenced machine; the disposal releases no hold (the delete does).
	"checkpoint_suspend_residue_disposals": "platform-operator R4 residue disposal of a held checkpoint; releases nothing",
	// Damage fences (0096, CKP-10 S2) carry the machine table's fence
	// function (reject_reboot_fenced_machine_write) on every write; DELETE is
	// refused by their retention guard first.
	"checkpoint_damage_fences": "damage fence of a machine's pre-claim resume; own reboot fence trigger",
	// Direct-delete inspection (0117) retains its hold across expiry.
	"checkpoint_cleanup_inspections": "direct-delete hold with its own reboot fence trigger",
	// Dead-VMM observations (0077, INS-40) are a node's typed exit class of
	// its own machine's current incarnation. The only writer calls
	// rebootUnfenced, which refuses a reboot-fenced machine.
	"machine_vmm_exits": "typed exit class of a dead VMM; evidence only, grants, starts and releases nothing",
	// The SEC-07 audit chain (0078) records actions; each is written in the
	// transaction of an action whose own tables carry the fence, and a
	// fenced action that rolls back takes its event with it.
	"audit_events":     "append-only audit record of actions; grants and changes nothing",
	"audit_chain_head": "audit chain tip; grants and changes nothing",
	// Node CA rotation state (0079, OPS-05 K2b) is installation scoped: the
	// control plane's rotation phase and the node CAs it retired.
	"node_ca_rotation": "installation-scoped node CA rotation phase; no machine lineage",
	"node_ca_retired":  "retired node CA identities; installation scoped, no machine lineage",
	// Publication credential holders (0081, SNP-06/SNP-13 S1) are an
	// administrator's record of which node holds which bucket credential:
	// node scoped, no machine lineage, and in S1 they grant nothing.
	"snapshot_publication_credential_holders": "administrator record of a node's bucket credential role; node scoped, no machine lineage",
	// The release security floor (0083, REL-05 A3) is installation scoped.
	"release_security_floor": "installation-scoped release security floor; no machine lineage",
	// Session record tombstones (0088, BRW-05) are body-less, immutable
	// records of pruned terminal, desktop, file-transfer and preview rows.
	// The prune only removes rows that ended at least a day ago and never
	// writes a fenced record; machine_id is kept as text, not as lineage.
	"session_record_tombstones": "pruned session records; immutable, no machine lineage foreign key",
	// Publication restore failure counts (0089, SNP-56 (a)) are a node's
	// typed diagnostic of its own failed import. The only writer calls
	// rebootUnfenced, and the abort a terminal count requests is a
	// publication_restore_aborts row, which 0084 fences.
	"publication_restore_attempts": "replay identities of fenced restore diagnostics, no release authority",
	"publication_restore_failures": "typed failure count of an unstarted publication restore; the abort it requests is fenced by 0084",
	// Customer domain reservations have no machine or route authority.
	"preview_customer_sites":        "project registration claim, no machine lineage",
	"preview_customer_reservations": "project origin history, no machine lineage",
	"preview_customer_challenges":   "domain challenge for a project reservation, no machine lineage",
	"preview_customer_withdrawals":  "retired project preview authority, no machine lineage",
	"preview_customer_proofs":       "domain verification receipt, no machine lineage",
	// Revoke checkpoint hold records (0090, CKP-104) count, at a node's
	// revoke, the holds that revoke leaves charged: node scoped, immutable,
	// and they release nothing.
	"node_revoke_checkpoint_holds": "checkpoint holds left charged by a node revoke; node scoped, no machine lineage",
}

// seedRebootFenceHistory writes one complete 0048-0059 lineage for machine m,
// using suffix s (one hex digit) to keep identifiers distinct per machine.
func seedRebootFenceHistory(ctx context.Context, t *testing.T, db *sql.DB, m, s string) {
	t.Helper()
	id := func(c string) string { return fmt.Sprintf("repeat('%s',31)||'%s'", c, s) }
	op := func(c string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(%s,'project','history','%s%s',decode(repeat('a',64),'hex'),'{}')`, id(c), c, s)
	}
	cp, attempt := id("1"), id("2")
	statements := []string{
		op("2"), op("3"), op("4"), op("5"), op("6"), op("7"), op("8"), op("9"), op("a"), op("b"), op("c"), op("d"), op("e"),
		fmt.Sprintf(`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,suspend_command,suspend_receipt,discovery_result,resume_issuer_id,resume_operation_id,resume_command)
 VALUES(%s,'project','%s','node','admin','operation-%s',%s,'running','{}',clock_timestamp(),'{}','{}','{}','admin',%s,'{}')`, cp, m, m, id("3"), attempt),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES(%s,%s,'project','%s','node','admin','{}')`, attempt, cp, m),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) VALUES(%s,%s,%s,'admin','{}')`, id("4"), attempt, cp),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_retirement_executions(retirement_operation_id,sequence,execution_sha256,request,execution) VALUES(%s,1,repeat('a',64),'{}','{}')`, id("4")),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command) VALUES(%s,%s,%s,%s,'admin','checkpoint_initial',1,'{}')`, id("5"), id("4"), attempt, cp),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_disposal_executions(disposal_operation_id,sequence,execution_sha256,request,execution) VALUES(%s,1,repeat('a',64),'{}','{}')`, id("5")),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt) VALUES(%s,%s,%s,1,'{}')`, attempt, cp, id("6")),
		fmt.Sprintf(`INSERT INTO checkpoint_transition_preparations(id,issuer_id,request_key,project_id,machine_id,checkpoint_id,node_id,policy_id,artifact_policy_id,evidence,evidence_sha256,expires_at) VALUES(%s,'admin','prep%s','project','%s',%s,'node',repeat('7',32),repeat('a',32),'{}',repeat('b',64),clock_timestamp()+interval '5 minutes')`, id("f"), s, m, cp),
		fmt.Sprintf(`INSERT INTO checkpoint_transition_preparation_acceptances(preparation_id) VALUES(%s)`, id("f")),
		fmt.Sprintf(`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id) VALUES(%s,%s,repeat('7',32),%s)`, attempt, id("f"), id("e")),
		fmt.Sprintf(`INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES(%s,%s,'cleanup','admin','{}')`, id("7"), attempt),
		fmt.Sprintf(`INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES(%s,repeat('a',64),'{}',clock_timestamp(),clock_timestamp()+interval '10 seconds'),(%s,repeat('b',64),'{}',clock_timestamp(),clock_timestamp()+interval '10 seconds')`, attempt, id("7")),
		fmt.Sprintf(`INSERT INTO checkpoint_transition_owner_observations(challenge_id,resume_operation_id,issuer_id,preparation_request) VALUES(%s,%s,'admin','{}')`, id("d"), attempt),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_recoveries(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,command) VALUES(%s,%s,%s,'admin',repeat('a',64),'{}')`, id("8"), attempt, cp),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_recovery_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES(%s,1,repeat('a',64),'{}','{}','{}')`, id("8")),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_recovery_repairs(repair_id,recovery_operation_id,sequence,issuer_id,prior_execution_sha256,command_sha256,command) VALUES(%s,%s,1,'admin',repeat('a',64),repeat('b',64),'{}')`, id("9"), id("8")),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_repair_grants(repair_id,sequence,execution_sha256,request,execution,grant_body) VALUES(%s,1,repeat('a',64),'{}','{}','{}')`, id("9")),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_disposals(operation_id,recovery_operation_id,resume_operation_id,checkpoint_id,issuer_id,copy_disk_mib,command) VALUES(%s,%s,%s,%s,'admin',1,'{}')`, id("a"), id("8"), attempt, cp),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_disposal_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES(%s,1,repeat('a',64),'{}','{}','{}')`, id("a")),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_disposal_repairs(repair_id,disposal_operation_id,generation,issuer_id,prior_execution_sha256,command_sha256) VALUES(%s,%s,1,'admin',repeat('a',64),repeat('b',64))`, id("b"), id("a")),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_cleanups(operation_id,disposal_operation_id,resume_operation_id,checkpoint_id,issuer_id,amounts,command) VALUES(%s,%s,%s,%s,'admin','{}','{}')`, id("c"), id("a"), attempt, cp),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_cleanup_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES(%s,1,repeat('a',64),'{}','{}','{}')`, id("c")),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_cleanup_repairs(repair_id,cleanup_operation_id,generation,issuer_id,prior_execution_sha256,command_sha256) VALUES(%s,%s,1,'admin',repeat('a',64),repeat('b',64))`, id("d"), id("c")),
		fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) VALUES(%s,'project','%s','node','template',%s,'ready','{}','{}',repeat('a',64),clock_timestamp())`, id("1"), m, id("e")),
		op("0"),
		fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state) VALUES(%s,%s,'project',%s,'node','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'verified')`, id("1"), id("0"), id("1")),
		fmt.Sprintf(`INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,collector_node_id,requested_by,tombstoned_at,grace_until,next_check_at) VALUES(%s,%s,'project','node','node','admin',clock_timestamp(),clock_timestamp(),clock_timestamp())`, id("9"), id("1")),
		fmt.Sprintf(`INSERT INTO snapshot_publication_collection_assignments(operation_id,tombstone_operation_id,publication_id,project_id,from_node_id,to_node_id,disposition,collection_started,requested_by,assigned_at) VALUES(%s,%s,%s,'project','node','other','source_declared_lost',false,'admin',clock_timestamp())`, id("b"), id("9"), id("1")),
	}
	for _, q := range statements {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("seed %s: %v\n%s", m, e, q)
		}
	}
}

func fenceError(e error) bool {
	var pg *pgconn.PgError
	return errors.As(e, &pg) && pg.Code == "23514" && pg.ConstraintName == "machine_reboot_recovery_fence"
}

// TestRebootFenceCompletenessUpgradeFencesHistoryTables upgrades a version-61
// schema with complete 0048-0059 lineages for a reboot-fenced and an unfenced
// machine. Upgrade preserves every row; afterwards every history table refuses
// new rows and updates for the fenced machine and only for it.
func TestRebootFenceCompletenessUpgradeFencesHistoryTables(t *testing.T) {
	db, ctx := testDatabase(t)
	// Machines are created at version 9, as earlier upgrade fixtures do, so
	// later migrations derive their incarnation columns.
	if e := apply(ctx, db, migrationPlan()[:9]); e != nil {
		t.Fatal(e)
	}
	base := []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','upgrade@example.test','unused',true); INSERT INTO projects(id,name) VALUES('project','Upgrade')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'),('other','lab','serial2',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
	}
	for _, m := range []string{"fenced", "open"} {
		base = append(base,
			fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('operation-%s','project','machine.create','key-%s',decode(repeat('a',64),'hex'),'{}')`, m, m),
			fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('%s','project','template','operation-%s','assignment-%s','node',repeat('d',64),1,1,'running','pending')`, m, m, m),
			fmt.Sprintf(`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('%s','node','project',1,320,1024)`, m),
		)
	}
	for _, q := range base {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%v\n%s", e, q)
		}
	}
	if e := apply(ctx, db, migrationPlan()[:61]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES(repeat('7',32),'admin','policy','lab','{}',repeat('a',64))`); e != nil {
		t.Fatal(e)
	}
	seedRebootFenceHistory(ctx, t, db, "fenced", "1")
	seedRebootFenceHistory(ctx, t, db, "open", "2")
	// The 0047 fence is recorded after the history it covers.
	for _, q := range []string{
		`INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES(repeat('5',32),'node','admin',repeat('a',64),'{}','{}','{}')`,
		`INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES(repeat('6',32),repeat('5',32),'node','fenced','project','admin','reboot',1,repeat('a',64),'{}','{}')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	snapshot := func(table string) string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(t)-'reboot_storage_release_receipt'-'transition_canceled_at'-'admitted_from'-'refusal'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at' ORDER BY (to_jsonb(t)-'reboot_storage_release_receipt'-'transition_canceled_at'-'admitted_from'-'refusal'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at')::text),'[]'::jsonb)::text FROM `+table+` t`).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := map[string]string{}
	for _, table := range append([]string{"machines", "machine_checkpoints", "machine_reservations", "operations", "machine_reboot_retirements"}, rebootFenceHistoryTables...) {
		before[table] = snapshot(table)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	for table, raw := range before {
		if snapshot(table) != raw {
			t.Fatalf("upgrade changed %s", table)
		}
	}
	var old string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=47`).Scan(&old); e != nil || old != Version47SHA256 {
		t.Fatal("migration 47 identity changed", e)
	}

	// Catalog coverage: each table created after migration 47 is fenced or
	// explicitly exempt, so a later migration must classify its tables.
	created := map[string]bool{}
	for _, migration := range migrationPlan()[47:] {
		for _, line := range strings.Split(migration.sql, "\n") {
			if rest, ok := strings.CutPrefix(line, "CREATE TABLE "); ok {
				created[strings.Fields(rest)[0]] = true
			}
		}
	}
	fenced := map[string]bool{}
	for _, table := range rebootFenceHistoryTables {
		fenced[table] = true
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_proc p ON p.oid=g.tgfoid WHERE c.relname=$1 AND c.relnamespace=current_schema()::regnamespace AND p.proname='reject_reboot_fenced_history_write' AND NOT g.tgisinternal`, table).Scan(&n); e != nil || n != 1 {
			t.Fatalf("%s fence triggers=%d err=%v", table, n, e)
		}
	}
	for table := range created {
		if !fenced[table] && rebootFenceExemptTables[table] == "" {
			t.Errorf("table %s from migrations 48 onward is neither reboot fenced nor exempt", table)
		}
	}
	// A table exempt because it carries its own fence must actually carry it,
	// on every write.
	for table, reason := range rebootFenceExemptTables {
		if !strings.Contains(reason, "own reboot fence trigger") {
			continue
		}
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid WHERE c.relname=$1 AND c.relnamespace=current_schema()::regnamespace AND g.tgname LIKE 'reboot_fence_%' AND NOT g.tgisinternal AND g.tgtype&(4|8|16)=(4|8|16) AND g.tgtype&2=2 AND g.tgtype&1=1`, table).Scan(&n); e != nil || n != 1 {
			t.Errorf("%s claims its own reboot fence trigger: triggers=%d err=%v", table, n, e)
		}
	}
	for table := range fenced {
		if !created[table] {
			t.Errorf("fenced table %s is not from migrations 48 onward", table)
		}
	}

	// Duplicate inserts reach the BEFORE trigger before uniqueness: the fenced
	// lineage is refused by the fence, the unfenced one by its own key.
	attempt := func(q string) error {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		_, e = tx.ExecContext(ctx, q)
		return e
	}
	lineage := map[string]string{}
	for _, table := range rebootFenceHistoryTables {
		var where string
		switch table {
		case "checkpoint_resume_attempts", "checkpoint_transition_preparations":
			where = "machine_id=$m"
		case "checkpoint_resume_retirements", "checkpoint_resume_disposals", "checkpoint_resume_copy_releases", "checkpoint_ordinary_resume_recoveries", "checkpoint_ordinary_resume_disposals", "checkpoint_ordinary_resume_cleanups":
			where = "checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id=$m)"
		case "snapshot_publication_tombstones", "snapshot_publication_collection_assignments":
			where = "publication_id IN (SELECT p.id FROM snapshot_publications p JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE d.source_machine_id=$m)"
		default:
			// Every remaining row is keyed by an identifier ending in the
			// machine's suffix digit.
			where = "right(to_jsonb(x)->>(SELECT a.attname FROM pg_attribute a WHERE a.attrelid='" + table + "'::regclass AND a.attnum=1),1)=$s"
		}
		lineage[table] = where
	}
	for _, table := range rebootFenceHistoryTables {
		for _, m := range []struct{ name, suffix string }{{"fenced", "1"}, {"open", "2"}} {
			where := strings.NewReplacer("$m", "'"+m.name+"'", "$s", "'"+m.suffix+"'").Replace(lineage[table])
			var rows int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` x WHERE `+where).Scan(&rows); e != nil || rows < 1 {
				t.Fatalf("%s/%s fixture rows=%d err=%v", table, m.name, rows, e)
			}
			e := attempt(`INSERT INTO ` + table + ` SELECT x.* FROM ` + table + ` x WHERE ` + where)
			var pg *pgconn.PgError
			if m.name == "fenced" && !fenceError(e) {
				t.Errorf("%s: fenced insert err=%v", table, e)
			}
			if m.name == "open" && (!errors.As(e, &pg) || pg.Code != "23505") {
				t.Errorf("%s: unfenced insert should reach its unique key, err=%v", table, e)
			}
			first := ""
			if e := db.QueryRowContext(ctx, `SELECT attname FROM pg_attribute WHERE attrelid=$1::regclass AND attnum=1`, table).Scan(&first); e != nil {
				t.Fatal(e)
			}
			update := attempt(`UPDATE ` + table + ` x SET ` + first + `=x.` + first + ` WHERE ` + where)
			if m.name == "open" {
				lineage[table+"/update"] = fmt.Sprint(update == nil)
			} else if lineage[table+"/update"] == "true" && !fenceError(update) {
				t.Errorf("%s: fenced update err=%v", table, update)
			} else if update == nil {
				t.Errorf("%s: fenced update accepted", table)
			}
		}
	}
	// Collection may still record why a fenced publication waits; nothing else.
	if e := attempt(`UPDATE snapshot_publication_tombstones SET deferred_reason='reboot_fenced',next_check_at=next_check_at+interval '1 minute' WHERE publication_id=repeat('1',31)||'1'`); e != nil {
		t.Fatal("fenced deferral refused", e)
	}
	for _, q := range []string{
		`UPDATE snapshot_publication_tombstones SET deferred_reason='reboot_fenced',next_check_at=next_check_at-interval '1 minute' WHERE publication_id=repeat('1',31)||'1'`,
		`UPDATE snapshot_publication_tombstones SET deferred_reason='upload_in_flight' WHERE publication_id=repeat('1',31)||'1'`,
		`UPDATE snapshot_publication_tombstones SET deferred_reason='reboot_fenced',collection_started_at=grace_until,collection_lease_until=clock_timestamp()+interval '1 hour' WHERE publication_id=repeat('1',31)||'1'`,
		`UPDATE snapshot_publication_tombstones SET revoked_at=clock_timestamp(),revoke_operation_id=repeat('3',31)||'1' WHERE publication_id=repeat('1',31)||'1'`,
		`UPDATE snapshot_publication_tombstones SET collector_node_id='other' WHERE publication_id=repeat('1',31)||'1'`,
	} {
		if e := attempt(q); !fenceError(e) {
			t.Errorf("fenced tombstone mutation err=%v: %s", e, q)
		}
	}
	if e := attempt(`UPDATE snapshot_publication_tombstones SET collector_node_id='other' WHERE publication_id=repeat('1',31)||'2'`); e != nil {
		t.Fatal("unfenced reassignment refused", e)
	}

	// The old row is fenced too: a fenced row can neither be moved to an
	// unfenced lineage nor deleted, and a row naming any fenced lineage is
	// refused even when another of its lineages is unfenced.
	for name, q := range map[string]string{
		"tombstone moved to an unfenced publication": `UPDATE snapshot_publication_tombstones SET revoked_at=clock_timestamp(),revoke_operation_id=repeat('3',31)||'2' WHERE publication_id=repeat('1',31)||'2';
UPDATE snapshot_publication_tombstones SET publication_id=repeat('1',31)||'2' WHERE publication_id=repeat('1',31)||'1'`,
		"assignment moved to an unfenced lineage": `UPDATE snapshot_publication_collection_assignments SET tombstone_operation_id=repeat('9',31)||'2',publication_id=repeat('1',31)||'2' WHERE operation_id=repeat('b',31)||'1'`,
		// The BEFORE trigger refuses before the assignment's foreign key does.
		"fenced tombstone deleted":  `DELETE FROM snapshot_publication_tombstones WHERE publication_id=repeat('1',31)||'1'`,
		"fenced assignment deleted": `DELETE FROM snapshot_publication_collection_assignments WHERE operation_id=repeat('b',31)||'1'`,
		"assignment naming a fenced tombstone and an unfenced publication": `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('4',32),'project','history','mixed',decode(repeat('a',64),'hex'),'{}');
INSERT INTO snapshot_publication_collection_assignments(operation_id,tombstone_operation_id,publication_id,project_id,from_node_id,to_node_id,disposition,collection_started,requested_by,assigned_at) VALUES(repeat('4',32),repeat('9',31)||'1',repeat('1',31)||'2','project','node','other','source_declared_lost',false,'admin',clock_timestamp())`,
		"assignment naming an unfenced tombstone and a fenced publication": `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('4',32),'project','history','mixed',decode(repeat('a',64),'hex'),'{}');
INSERT INTO snapshot_publication_collection_assignments(operation_id,tombstone_operation_id,publication_id,project_id,from_node_id,to_node_id,disposition,collection_started,requested_by,assigned_at) VALUES(repeat('4',32),repeat('9',31)||'2',repeat('1',31)||'1','project','node','other','source_declared_lost',false,'admin',clock_timestamp())`,
		"resume attempt naming an unfenced machine and a fenced checkpoint": `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('4',32),'project','history','mixed',decode(repeat('a',64),'hex'),'{}');
INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES(repeat('4',32),repeat('1',31)||'1','project','open','node','admin','{}')`,
		// An execution grant's operation must be a transition attempt or one of
		// its lifecycle operations; any other operation has no machine lineage.
		"execution grant without lineage": `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES(repeat('3',31)||'2',repeat('c',64),'{}',clock_timestamp(),clock_timestamp()+interval '10 seconds')`,
	} {
		if e := attempt(q); !fenceError(e) {
			t.Errorf("%s: err=%v", name, e)
		}
	}
	// Deleting an unfenced assignment is not a fence matter.
	if e := attempt(`DELETE FROM snapshot_publication_collection_assignments WHERE operation_id=repeat('b',31)||'2'`); e != nil {
		t.Fatal("unfenced assignment delete refused", e)
	}
}
