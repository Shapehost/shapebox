//go:build integration

package migrations

import "testing"

func TestOrdinaryResumeRecoveryUpgradePreservesUnacknowledgedHistory(t *testing.T) {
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

	if e := apply(ctx, db, migrationPlan()[:46]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('suspend','project','machine.suspend','suspend',decode(repeat('a',64),'hex'),'{}'),('resume','project','machine.resume','resume',decode(repeat('b',64),'hex'),'{}');
 INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,suspend_command,suspend_receipt,discovery_result,resume_issuer_id,resume_operation_id,resume_command)
 VALUES(repeat('f',32),'project','machine','node','admin','operation','suspend','resuming','{}',clock_timestamp(),'{}','{}','{}','admin','resume','{"historical":"unchanged"}');
 INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES(repeat('f',32),'project','node',4096)`); e != nil {
		t.Fatal(e)
	}

	if err := apply(ctx, db, migrationPlan()[:51]); err != nil {
		t.Fatal(err)
	}
	tables := []string{"machine_checkpoints", "checkpoint_resume_attempts", "machine_reservations", "machine_checkpoint_reservations", "operations", "checkpoint_resume_retirements", "checkpoint_transition_attempts"}
	snapshot := func(table string) string {
		t.Helper()
		var raw string
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(t)-'reboot_storage_release_receipt'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at' ORDER BY (to_jsonb(t)-'reboot_storage_release_receipt'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at')::text),'[]'::jsonb)::text FROM `+table+` t`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := map[string]string{}
	for _, table := range tables {
		before[table] = snapshot(table)
	}
	for i := 0; i < 2; i++ {
		if err := Apply(ctx, db); err != nil {
			t.Fatal(err)
		}
		if err := Verify(ctx, db); err != nil {
			t.Fatal(err)
		}
		for _, table := range tables {
			if snapshot(table) != before[table] {
				t.Fatalf("upgrade changed retained %s", table)
			}
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_resume_recoveries`).Scan(&n); err != nil || n != 0 {
			t.Fatal("invented recovery authority", n, err)
		}
	}
	var old string
	if err := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=51`).Scan(&old); err != nil || old != Version51SHA256 {
		t.Fatal("changed migration51", old, err)
	}
}
