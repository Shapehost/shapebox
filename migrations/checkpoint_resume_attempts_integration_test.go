//go:build integration

package migrations

import "testing"

// Upgrade preserves the canonical 46/47 migration identities and does not
// manufacture a retirement, authorization or resource release.
func TestCheckpointResumeAttemptsUpgrade(t *testing.T) {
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
	var before string
	if e := db.QueryRowContext(ctx, `SELECT (to_jsonb(c)-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at')::text FROM machine_checkpoints c WHERE id=repeat('f',32)`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	var old string
	if e := db.QueryRowContext(ctx, `SELECT string_agg(version::text||':'||sha256,',' ORDER BY version) FROM schema_migrations`).Scan(&old); e != nil {
		t.Fatal(e)
	}
	if e := apply(ctx, db, migrationPlan()[:47]); e != nil {
		t.Fatal(e)
	}
	var canonical string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=47`).Scan(&canonical); e != nil || canonical != "89de3131b526161bf1534aa91101881038eade5e0f0aa917ade177ba6f50d060" {
		t.Fatal("canonical migration47 changed", e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
		var after string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(version::text||':'||sha256,',' ORDER BY version) FROM schema_migrations WHERE version<=46`).Scan(&after); e != nil || after != old {
			t.Fatal("historical checksums changed", e)
		}
	}
	for _, table := range []string{"checkpoint_resume_retirements", "checkpoint_resume_retirement_executions"} {
		var count int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&count); e != nil || count != 0 {
			t.Fatal("fabricated recovery", table, e)
		}
	}
	var after string
	if e := db.QueryRowContext(ctx, `SELECT (to_jsonb(c)-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at')::text FROM machine_checkpoints c WHERE id=repeat('f',32)`).Scan(&after); e != nil || after != before {
		t.Fatal("checkpoint changed during backfill", e)
	}
	var command string
	var extra int64
	var receiptNull bool
	if e := db.QueryRowContext(ctx, `SELECT command::text,additional_disk_mib,resume_receipt IS NULL FROM checkpoint_resume_attempts WHERE operation_id='resume'`).Scan(&command, &extra, &receiptNull); e != nil || command != `{"historical": "unchanged"}` || extra != 0 || !receiptNull {
		t.Fatal("historical attempt not preserved", command, extra, e)
	}
	var held bool
	if e := db.QueryRowContext(ctx, `SELECT released_at IS NULL AND disk_mib=4096 FROM machine_checkpoint_reservations WHERE checkpoint_id=repeat('f',32)`).Scan(&held); e != nil || !held {
		t.Fatal("checkpoint charge released", e)
	}
	if _, e := db.ExecContext(ctx, `DELETE FROM checkpoint_resume_attempts WHERE operation_id='resume'`); e == nil {
		t.Fatal("historical attempt deleted")
	}

}
