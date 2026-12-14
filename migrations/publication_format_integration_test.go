//go:build integration

package migrations

import "testing"

func TestPublicationFormatUpgradePreservesVersion25(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	if e := apply(ctx, db, plan[:25]); e != nil {
		t.Fatal(e)
	}
	// Seed through the v25 foreign keys before the format columns exist.
	var legacy string
	if _, e := db.ExecContext(ctx, `
		INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','upgrade@example.test','unused',true);
		INSERT INTO projects(id,name) VALUES('project','Upgrade');
		INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
			VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),now(),now()+interval '1 hour');
		INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
			VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64));
		INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib)
			VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512);
		INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
			VALUES('create','project','machine.create','create',decode(repeat('a',64),'hex'),'{}'),
			      ('capture','project','snapshot.create','capture',decode(repeat('b',64),'hex'),'{}'),
			      ('publish','project','snapshot.publish','publish',decode(repeat('c',64),'hex'),'{}');
		INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state)
			VALUES('machine','project','template','create','create','assignment','node',repeat('d',64),1,1,'running','pending');
		INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
			VALUES('create','machine','node','assignment',1,1,repeat('d',64));
		INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at)
			VALUES(repeat('1',32),'project','machine','node','template','capture','ready','{}','{}',repeat('a',64),now());
		INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib)
			VALUES(repeat('2',32),'publish','project',repeat('1',32),'node','backend',repeat('b',64),'local',repeat('a',64),'{"version":1}',256,40)`); e != nil {
		t.Fatal("seed v25", e)
	}
	if e := db.QueryRowContext(ctx, `SELECT to_jsonb(p)::text FROM snapshot_publications p`).Scan(&legacy); e != nil {
		t.Fatal(e)
	}
	if e := apply(ctx, db, plan[:26]); e != nil {
		t.Fatal(e)
	}
	var preserved bool
	if e := db.QueryRowContext(ctx, `
		SELECT to_jsonb(p) = $1::jsonb || '{"manifest_version":1,"manifest_format":"raw-zero-v1","encoder_profile":""}'::jsonb
		FROM snapshot_publications p WHERE id=repeat('2',32)`, legacy).Scan(&preserved); e != nil || !preserved {
		t.Fatal("v26 changed legacy publication or missed the v1 tuple", e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal("replay", e)
	}
	var checksum string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=25`).Scan(&checksum); e != nil || checksum != Version25SHA256 {
		t.Fatal("prior checksum", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='snapshot_publications' AND column_name IN ('manifest_version','manifest_format','encoder_profile') AND is_nullable='NO' AND column_default IS NOT NULL`).Scan(&n); e != nil || n != 3 {
		t.Fatal("legacy defaults", n, e)
	}
}
