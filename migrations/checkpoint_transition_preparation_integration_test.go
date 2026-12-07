//go:build integration

package migrations

import "testing"

// Schema preservation intentionally exercises opaque historical JSON rows:
// upgrading a database must not reinterpret or invent host execution evidence.
func TestCheckpointTransitionPreparationUpgradePreservesHistory(t *testing.T) {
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

	if e := apply(ctx, db, migrationPlan()[:48]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES
 ('retirement','project','machine.checkpoint.resume-retire','retirement',decode(repeat('c',64),'hex'),'{}'),
 ('retry','project','machine.resume','retry',decode(repeat('d',64),'hex'),'{}');
 INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command,result,retry_ownership,completed_at)
 VALUES('retirement','resume',repeat('f',32),'admin','{"source":"historical command"}','{"source":"historical terminal retirement"}','{"source":"historical retired attempt chain"}',clock_timestamp());
 INSERT INTO checkpoint_resume_retirement_executions(retirement_operation_id,sequence,execution_sha256,request,execution)
 VALUES('retirement',1,repeat('e',64),'{"source":"historical preparation"}','{"source":"historical authorization"}');
 INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib)
 VALUES('retry',repeat('f',32),'project','machine','node','admin','{"source":"historical retry with independent copy"}',832);
 UPDATE machine_checkpoints SET resume_operation_id='retry',resume_command='{"source":"historical retry with independent copy"}' WHERE id=repeat('f',32);
 `); e != nil {
		t.Fatal(e)
	}
	if e := apply(ctx, db, migrationPlan()[:49]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('dispose','project','machine.checkpoint.resume-dispose','dispose',decode(repeat('e',64),'hex'),'{}'); INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command) VALUES('dispose','retirement','resume',repeat('f',32),'admin','checkpoint_initial',832,'{"preserved":"disposal"}')`); e != nil {
		t.Fatal(e)
	}
	tables := []string{"checkpoint_resume_disposals", "checkpoint_resume_disposal_executions", "checkpoint_resume_copy_releases", "schema_migrations", "machine_checkpoints", "machine_checkpoint_reservations", "machine_reservations", "checkpoint_resume_attempts", "checkpoint_resume_retirements", "checkpoint_resume_retirement_executions"}
	snapshot := func(table string) string {
		t.Helper()
		where := ""
		if table == "schema_migrations" {
			where = " WHERE t.version<=49"
		}
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(t)-'reboot_storage_release_receipt'-'refusal'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at' ORDER BY (to_jsonb(t)-'reboot_storage_release_receipt'-'refusal'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at')::text),'[]'::jsonb)::text FROM `+table+` t`+where).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := map[string]string{}
	for _, table := range tables {
		before[table] = snapshot(table)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
		for _, table := range tables {
			if snapshot(table) != before[table] {
				t.Fatalf("upgrade changed %s", table)
			}
		}
		for _, table := range []string{"checkpoint_transition_policies", "checkpoint_transition_policy_revocations", "checkpoint_transition_preparations", "checkpoint_transition_preparation_acceptances"} {
			var n int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); e != nil || n != 0 {
				t.Fatal("invented transition authority", table, n, e)
			}
		}
	}
	var attempts int
	var additional int64
	if e := db.QueryRowContext(ctx, `SELECT count(*),sum(additional_disk_mib) FROM checkpoint_resume_attempts`).Scan(&attempts, &additional); e != nil || attempts != 2 || additional != 832 {
		t.Fatal("attempt allocation changed", attempts, additional, e)
	}
	for _, statement := range []string{`UPDATE checkpoint_resume_attempts SET additional_disk_mib=0 WHERE operation_id='retry'`, `DELETE FROM checkpoint_resume_retirements WHERE operation_id='retirement'`, `DELETE FROM checkpoint_resume_retirement_executions WHERE retirement_operation_id='retirement'`} {
		if _, e := db.ExecContext(ctx, statement); e == nil {
			t.Fatal("upgrade lost immutable history guard")
		}
	}
}
