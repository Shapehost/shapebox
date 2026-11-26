//go:build integration

package migrations

import (
	"fmt"
	"testing"
)

// TestCheckpointResumeRetirementRefusalUpgrade upgrades a version-74 schema
// holding an admitted retirement with an execution row (CKP-103, 0075).
// Upgrade keeps it unsettled; afterwards a retirement is settled by exactly
// one of result or refusal, a refused one is immutable, a retirement with an
// execution row can never be refused, and only one unrefused retirement may
// exist per attempt while refused ones stay as history.
func TestCheckpointResumeRetirementRefusalUpgrade(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:9]); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','upgrade@example.test','unused',true); INSERT INTO projects(id,name) VALUES('project','Upgrade')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'),('other','lab','serial2',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('operation-open','project','machine.create','key-open',decode(repeat('a',64),'hex'),'{}')`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('open','project','template','operation-open','assignment-open','node',repeat('d',64),1,1,'running','pending')`,
		`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('open','node','project',1,320,1024)`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%v\n%s", e, q)
		}
	}
	if e := apply(ctx, db, migrationPlan()[:74]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES(repeat('7',32),'admin','policy','lab','{}',repeat('a',64))`); e != nil {
		t.Fatal(e)
	}
	seedRebootFenceHistory(ctx, t, db, "open", "2")
	id := func(c string) string { return fmt.Sprintf("repeat('%s',31)||'2'", c) }
	executed, attempt, cp := id("4"), id("2"), id("1")
	var before string
	if e := db.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM checkpoint_resume_retirements r WHERE operation_id=`+executed).Scan(&before); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var after string
	if e := db.QueryRowContext(ctx, `SELECT (to_jsonb(r)-'refusal')::text FROM checkpoint_resume_retirements r WHERE operation_id=`+executed+` AND refusal IS NULL AND completed_at IS NULL`).Scan(&after); e != nil || after != before {
		t.Fatalf("upgrade changed the admitted retirement: %v\n%s\n%s", e, before, after)
	}
	// A second unrefused retirement of the same attempt is refused.
	retirement := func(op string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(%[1]s,'project','history','r'||%[1]s,decode(repeat('a',64),'hex'),'{}');
 INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) VALUES(%[1]s,%[2]s,%[3]s,'admin','{}')`, op, attempt, cp)
	}
	must := func(q string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%v\n%s", e, q)
		}
	}
	refuse := func(q string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q); e == nil {
			t.Fatalf("accepted\n%s", q)
		}
	}
	refuse(retirement(id("a")))
	// The admitted retirement has an execution row: it can never be refused.
	refuse(`UPDATE checkpoint_resume_retirements SET refusal='{}',completed_at=clock_timestamp() WHERE operation_id=` + executed)
	// Settle it by its result, then admit and refuse a later retirement.
	must(`UPDATE checkpoint_resume_retirements SET result='{}',retry_ownership='{}',completed_at=clock_timestamp() WHERE operation_id=` + executed)
	refuse(retirement(id("a")))
	refuse(`UPDATE checkpoint_resume_retirements SET refusal='{}' WHERE operation_id=` + executed)
}

// TestCheckpointResumeRetirementRefusalSettlement exercises the 0075 rules on
// a fresh schema: one outcome, completed_at with either outcome, immutable
// refusal history and a corrected retirement after any number of refusals.
func TestCheckpointResumeRetirementRefusalSettlement(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:9]); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','upgrade@example.test','unused',true); INSERT INTO projects(id,name) VALUES('project','Upgrade')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('operation-open','project','machine.create','key-open',decode(repeat('a',64),'hex'),'{}')`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('open','project','template','operation-open','assignment-open','node',repeat('d',64),1,1,'running','pending')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%v\n%s", e, q)
		}
	}
	// The claimed attempt is recorded before 0048, which derives its history.
	if e := apply(ctx, db, migrationPlan()[:46]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('suspend','project','machine.suspend','suspend',decode(repeat('a',64),'hex'),'{}'),('resume','project','machine.resume','resume',decode(repeat('b',64),'hex'),'{}');
 INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,suspend_command,suspend_receipt,discovery_result,resume_issuer_id,resume_operation_id,resume_command)
 VALUES(repeat('f',32),'project','open','node','admin','operation-open','suspend','resuming','{}',clock_timestamp(),'{}','{}','{}','admin','resume','{}')`); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	must := func(q string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%v\n%s", e, q)
		}
	}
	refuse := func(q string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q); e == nil {
			t.Fatalf("accepted\n%s", q)
		}
	}
	retire := func(op string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%[1]s','project','machine.checkpoint.resume-retire','%[1]s',decode(repeat('a',64),'hex'),'{}');
 INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) VALUES('%[1]s','resume',repeat('f',32),'admin','{}')`, op)
	}
	must(retire("r1"))
	refuse(retire("r2"))
	refuse(`UPDATE checkpoint_resume_retirements SET refusal='{}' WHERE operation_id='r1'`)
	refuse(`UPDATE checkpoint_resume_retirements SET completed_at=clock_timestamp() WHERE operation_id='r1'`)
	refuse(`UPDATE checkpoint_resume_retirements SET refusal='[]',completed_at=clock_timestamp() WHERE operation_id='r1'`)
	refuse(`UPDATE checkpoint_resume_retirements SET refusal='{}',result='{}',retry_ownership='{}',completed_at=clock_timestamp() WHERE operation_id='r1'`)
	must(`UPDATE checkpoint_resume_retirements SET preparation_request='{}' WHERE operation_id='r1'`)
	must(`UPDATE checkpoint_resume_retirements SET refusal='{}',completed_at=clock_timestamp() WHERE operation_id='r1'`)
	for _, q := range []string{
		`UPDATE checkpoint_resume_retirements SET refusal=NULL,completed_at=NULL WHERE operation_id='r1'`,
		`UPDATE checkpoint_resume_retirements SET refusal='{"other":1}' WHERE operation_id='r1'`,
		`UPDATE checkpoint_resume_retirements SET preparation_request='{"other":1}' WHERE operation_id='r1'`,
		`UPDATE checkpoint_resume_retirements SET refusal=NULL,result='{}',retry_ownership='{}' WHERE operation_id='r1'`,
		`DELETE FROM checkpoint_resume_retirements WHERE operation_id='r1'`,
	} {
		refuse(q)
	}
	// A corrected retirement of the same attempt; refused history stays.
	must(retire("r2"))
	refuse(retire("r3"))
	must(`UPDATE checkpoint_resume_retirements SET result='{}',retry_ownership='{}',completed_at=clock_timestamp() WHERE operation_id='r2'`)
	var rows, unrefused int
	if e := db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE refusal IS NULL) FROM checkpoint_resume_retirements WHERE resume_operation_id='resume'`).Scan(&rows, &unrefused); e != nil || rows != 2 || unrefused != 1 {
		t.Fatal("history", rows, unrefused, e)
	}
}
