//go:build integration

package migrations

import "testing"

func TestDeletionUpgradePreservesPendingAdmissions(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}}
	if e := apply(ctx, db, prior); e != nil {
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
	if _, e := db.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES('operation','machine','assignment','node',repeat('e',64))`); e != nil {
		t.Fatal(e)
	}
	snapshot := func() [5]string {
		t.Helper()
		var result [5]string
		for i, table := range []string{"machines", "operations", "outbox_events", "machine_reservations", "machine_command_receipts"} {
			if e := db.QueryRowContext(ctx, `SELECT (to_jsonb(r)-'current_operation_id'-'compute_released_at'-'disk_released_at'-'reboot_compute_release_receipt'-'reboot_storage_release_receipt'-'desired_revision'-'observed_at'-'observed_revision'-'runtime_started_at'-'runtime_stopped_at')::text FROM `+table+` r`).Scan(&result[i]); e != nil {
				t.Fatal(e)
			}
		}
		return result
	}
	before := snapshot()
	for iteration := 0; iteration < 2; iteration++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		requireUpgradeRebootReceiptsAbsent(t, ctx, db)
		if after := snapshot(); after != before {
			t.Fatal("upgrade/replay changed pending assignment, reservation, operation or outbox")
		}
		var count int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_deletions`).Scan(&count); e != nil || count != 0 {
			t.Fatal("upgrade manufactured deletion requests", count, e)
		}
	}
	var initial bool
	if e := db.QueryRowContext(ctx, `SELECT observed_state='pending' AND observed_revision=0 AND observed_at IS NULL AND runtime_started_at IS NULL AND runtime_stopped_at IS NULL AND NOT runtime_current FROM machine_runtime_inventory WHERE id='machine'`).Scan(&initial); e != nil || !initial {
		t.Fatal("upgrade fabricated runtime observation", initial, e)
	}

}
