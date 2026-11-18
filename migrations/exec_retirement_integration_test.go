//go:build integration

package migrations

import (
	"strings"
	"testing"
)

func TestExecRetirementUpgradePreservesVersion44(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:9]); e != nil {
		t.Fatal(e)
	}
	for _, sql := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','upgrade@example.test','unused',true); INSERT INTO projects(id,name) VALUES('project','Upgrade')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('operation','project','machine.create','key',decode(repeat('a',64),'hex'),'{"template_id":"template"}')`,
		`INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES('event','operation','operation.requested','{"version":1,"action":"machine.create","historical":"unchanged"}')`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('machine','project','template','operation','assignment','node',repeat('d',64),1,1,'running','pending')`,
		`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('machine','node','project',1,320,1024)`,
	} {
		if _, e := db.ExecContext(ctx, sql); e != nil {
			t.Fatal(e)
		}
	}

	if e := apply(ctx, db, migrationPlan()[:44]); e != nil {
		t.Fatal(e)
	}
	// now() is statement-stable; separate clock_timestamp() calls can differ by a
	// microsecond and break 0016's private_until=expires_at+15 minutes check.
	_, e := db.ExecContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status,request_window_unix) VALUES(repeat('e',32),'project','machine','admin','legacy',decode(repeat('b',64),'hex'),'node','operation','assignment',repeat('c',64),now(),now()+interval '1 minute',now()+interval '16 minutes','pending',0)`)
	if e != nil {
		t.Fatal(e)
	}
	var before, after string
	if e = db.QueryRowContext(ctx, `SELECT to_jsonb(e)::text FROM machine_execs e`).Scan(&before); e != nil {
		t.Fatal(e)
	}

	if e = apply(ctx, db, migrationPlan()[:45]); e != nil {
		t.Fatal(e)
	}
	var version45Before, version45After string
	if e = db.QueryRowContext(ctx, `SELECT jsonb_build_object('execs',(SELECT jsonb_agg(to_jsonb(e)) FROM machine_execs e),'machines',(SELECT jsonb_agg(to_jsonb(m)) FROM machines m),'operations',(SELECT jsonb_agg(to_jsonb(o)) FROM operations o))::text`).Scan(&version45Before); e != nil {
		t.Fatal(e)
	}
	// Recovery migration47 must preserve the complete version46 reservation row;
	// its new receipt column starts NULL and must not fabricate accounting.
	if e = apply(ctx, db, migrationPlan()[:46]); e != nil {
		t.Fatal(e)
	}
	var reservation46 string
	if e = db.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM machine_reservations r`).Scan(&reservation46); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e = Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e = Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}

	if e = db.QueryRowContext(ctx, `SELECT jsonb_build_object('execs',(SELECT jsonb_agg(to_jsonb(e)) FROM machine_execs e),'machines',(SELECT jsonb_agg(to_jsonb(m)) FROM machines m),'operations',(SELECT jsonb_agg(to_jsonb(o)) FROM operations o))::text`).Scan(&version45After); e != nil || version45After != version45Before {
		t.Fatal("version45 data changed", e)
	}
	var reservationAfter string
	if e = db.QueryRowContext(ctx, `SELECT (to_jsonb(r)-'reboot_compute_release_receipt'-'reboot_storage_release_receipt')::text FROM machine_reservations r`).Scan(&reservationAfter); e != nil || reservationAfter != reservation46 {
		t.Fatal("version46 accounting changed", e)
	}
	var recoveryRows int
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_recovery_registrations)+(SELECT count(*) FROM machine_reboot_retirements)+(SELECT count(*) FROM machine_reservations WHERE reboot_compute_release_receipt IS NOT NULL)`).Scan(&recoveryRows); e != nil || recoveryRows != 0 {
		t.Fatal("upgrade fabricated recovery", e)
	}
	var function string
	if e = db.QueryRowContext(ctx, `SELECT pg_get_functiondef('guard_exec_retirement_lifecycle()'::regprocedure)`).Scan(&function); e != nil || !strings.Contains(function, "machines_exec_retirement_pending") {
		t.Fatal("missing named diagnostic", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT (to_jsonb(e)-'helper_retirement_eligible')::text FROM machine_execs e`).Scan(&after); e != nil || after != before {
		t.Fatal("pre-upgrade identity changed", e)
	}
	var eligible bool
	if e = db.QueryRowContext(ctx, `SELECT helper_retirement_eligible FROM machine_execs`).Scan(&eligible); e != nil || eligible {
		t.Fatal("old helper result retroactively eligible", e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM exec_helper_retirements`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade fabricated retirement", e)
	}
}
