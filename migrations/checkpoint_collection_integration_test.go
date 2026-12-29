//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"testing"
)

func suspendedCheckpointAt42(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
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

	if e := apply(ctx, db, migrationPlan()[:42]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('suspend','project','machine.suspend','suspend',decode(repeat('a',64),'hex'),'{}'); INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES(repeat('f',32),'project','machine','node','admin','operation','suspend','suspended','{}',clock_timestamp()); INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES(repeat('f',32),'project','node',4096)`); e != nil {
		t.Fatal(e)
	}
	return db, ctx
}

func TestCheckpointCollectionUpgradePreservesVersion42(t *testing.T) {
	db, ctx := suspendedCheckpointAt42(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('cold','project','machine.checkpoint.cold-recover','cold',decode(repeat('a',64),'hex'),'{}'); INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,source_disk_mib) VALUES('cold',repeat('f',32),'project','machine','node','admin','{}',1024)`); e != nil {
		t.Fatal(e)
	}
	snapshot := func() [7]string {
		var out [7]string
		for i, table := range []string{"machines", "operations", "machine_incarnations", "machine_reservations", "machine_checkpoints", "machine_checkpoint_reservations", "machine_checkpoint_cold_recoveries"} {
			if e := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(r)-'collect_operation_id'-'collect_command'-'collect_receipt'-'disk_released_at'-'reboot_compute_release_receipt'-'reboot_storage_release_receipt'-'transition_canceled_at'-'admitted_from'-'disposal_operation_id'-'disposal_command'-'disposal_receipt'-'launch_recovery_operation_id'-'launch_recovery_command'-'launch_recovery_receipt'-'contained_recovery_operation_id'-'contained_recovery_command'-'contained_recovery_receipt'-'suspend_failure'-'suspend_failure_recorded_at'-'suspend_probe'-'suspend_observation'-'suspend_abort_operation_id'-'suspend_abort_command'-'suspend_abort_receipt'-'suspend_abort_refusal'-'suspend_abort_refused_at' ORDER BY to_jsonb(r)::text)::text FROM `+table+` r`).Scan(&out[i]); e != nil {
				t.Fatal(e)
			}
		}
		return out
	}
	before := snapshot()
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		requireUpgradeRebootReceiptsAbsent(t, ctx, db)
		if snapshot() != before {
			t.Fatal("history changed")
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoints WHERE collect_operation_id IS NOT NULL OR collect_command IS NOT NULL OR collect_receipt IS NOT NULL`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade fabricated collection", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET collect_receipt='{}'`); e == nil {
		t.Fatal("unbound receipt accepted")
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET collect_command='{}'`); e == nil {
		t.Fatal("unbound command accepted")
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NOT NULL`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade released checkpoint holds", e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations WHERE released_at IS NOT NULL`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade released machine hold", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('collect','project','machine.checkpoint.collect','collect',decode(repeat('a',64),'hex'),'{}'); UPDATE machine_checkpoints SET collect_operation_id='collect',collect_command='{}',state='collecting'`); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET collect_receipt='[]'`); e == nil {
		t.Fatal("array receipt accepted")
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET collect_receipt=jsonb_build_object('large',repeat('a',262144))`); e == nil {
		t.Fatal("oversized receipt accepted")
	}
}
