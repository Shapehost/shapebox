//go:build integration && linux

package m3teardown

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestAbandonQueryAgainstMigratedSchema: the abandon mode's read-only
// snapshot decodes strictly on the migrated schema, and over the W3c rows
// (W3b's settled machine beside W3c's stuck one) it equals the bound shape,
// while the transition snapshot equals abandonTransition. The rows are
// seeded with triggers and foreign keys off: only the reading predicates are
// under test.
func TestAbandonQueryAgainstMigratedSchema(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set an isolated AGENTS_CLOUD_TEST_DATABASE_URL with CREATEDB and CREATEROLE")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var random [6]byte
	rand.Read(random[:])
	name := "m3ab_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skip("test role cannot create a database: ", err)
	}
	defer admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	dbConfig := config.Copy()
	dbConfig.Database = name
	db := stdlib.OpenDB(*dbConfig)
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	query := func(q string, out any) {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := decodeOne(raw, out); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
	}
	var empty AbandonCP
	query(abandonQuery, &empty)
	if len(empty.Machines)+len(empty.MachineReservations)+len(empty.Checkpoints)+len(empty.CheckpointReservations)+len(empty.Attempts)+len(empty.Retirements) != 0 {
		t.Fatalf("empty schema %+v", empty)
	}
	a := w3cAbandon
	seed, err := db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = seed.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		seed.Rollback()
		t.Skip("seeding needs a superuser test role: ", err)
	}
	w3b := struct{ machine, owner, checkpoint, suspend, resume string }{"af63683a885a11cfe24e99bbc239c1b1", "8f361c2ee9ed1fe61c872cf6a80e5748", "bd04633b65bb4f867418af627356ca3b", "0b5a411d0b5a411d0b5a411d0b5a411d", "1e58894a6bab02811d2e2b27f6b07079"}
	machine := `INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES($1,'p',$8,'tpl',$2,$3,$4,$5,1,$6,$7,repeat('9',64))`
	checkpoint := `INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_receipt,resume_operation_id,resume_command,resume_issuer_id,resume_receipt) VALUES($1,'p',$2,'n','u',$3,$4,$5,'{}',clock_timestamp(),'{}','{}','{}',$6,'{}','u',$7::jsonb)`
	attempt := `INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,resume_receipt) VALUES($1,$2,'p',$3,$5,'u','{}',$4::jsonb)`
	for _, s := range []struct {
		q    string
		args []any
	}{
		// W3b: deleted, its checkpoint retired by the checkpoint-delete
		// cleanup, its launched resume recorded, every hold released.
		{machine, []any{w3b.machine, "deleted", "deleted", 2, "asg-w3b", w3b.owner, w3b.resume, a.Node}},
		{`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib,released_at) VALUES($1,'n','p',1,1024,3584,clock_timestamp())`, []any{w3b.machine}},
		{checkpoint, []any{w3b.checkpoint, w3b.machine, w3b.owner, w3b.suspend, "retired", w3b.resume, "{}"}},
		{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib,released_at,release_receipt) VALUES($1,'p','n',10944,clock_timestamp(),'{}')`, []any{w3b.checkpoint}},
		{attempt, []any{w3b.resume, w3b.checkpoint, w3b.machine, "{}", a.Node}},
		// W3c, stuck at F.4.
		{machine, []any{a.Machine, "running", "resuming", a.MachineGeneration, "asg-w3c", a.Owner, a.ResumeOp, a.Node}},
		{`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,'n','p',$2,$3,$4)`, []any{a.Machine, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB}},
		{checkpoint, []any{a.Checkpoint, a.Machine, a.Owner, a.SuspendOp, "resume_retiring", a.ResumeOp, nil}},
		{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES($1,'p','n',$2)`, []any{a.Checkpoint, a.CheckpointMiB}},
		{attempt, []any{a.ResumeOp, a.Checkpoint, a.Machine, nil, a.Node}},
		{`INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command,preparation_request) VALUES($1,$2,$3,'u','{}','{}')`, []any{a.Retirement, a.ResumeOp, a.Checkpoint}},
	} {
		if _, err = seed.ExecContext(ctx, s.q, s.args...); err != nil {
			seed.Rollback()
			t.Fatal(s.q, err)
		}
	}
	if err = seed.Commit(); err != nil {
		t.Fatal(err)
	}
	var got AbandonCP
	query(abandonQuery, &got)
	if want := expectedAbandonCP(&a); !reflect.DeepEqual(got, want) {
		t.Fatalf("abandon snapshot\n got %+v\nwant %+v", got, want)
	}
	var ts TransitionState
	query(transitionQuery, &ts)
	if ts != abandonTransition {
		t.Fatalf("transition snapshot %+v, want %+v", ts, abandonTransition)
	}
	var cp ControlPlaneState
	query(controlPlaneQuery, &cp)
	if cp.MachinesNotDeleted != 1 || cp.MachineHolds != 1 || cp.CheckpointHolds != 1 || cp.CheckpointsOpen != 1 || cp.SnapshotHolds+cp.PublicationHolds+cp.TransferReferences != 0 {
		t.Fatalf("r3 counts %+v", cp)
	}
	// A partial release of the machine's reservation makes the shape differ.
	replica := func(q string, args ...any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(q, err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	replica(`UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, a.Machine)
	got = AbandonCP{}
	query(abandonQuery, &got)
	if reflect.DeepEqual(got, expectedAbandonCP(&a)) || !got.MachineReservations[0].ComputeReleased {
		t.Fatalf("a compute-released reservation still matched: %+v", got.MachineReservations)
	}
	replica(`UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1`, a.Machine)
	got = AbandonCP{}
	query(abandonQuery, &got)
	if !reflect.DeepEqual(got, expectedAbandonCP(&a)) {
		t.Fatalf("restored snapshot differs: %+v", got)
	}
	// One execution row makes the shape differ.
	if _, err = db.ExecContext(ctx, `INSERT INTO checkpoint_resume_retirement_executions(retirement_operation_id,sequence,execution_sha256,request,execution) VALUES($1,1,repeat('e',64),'{}','{}')`, a.Retirement); err != nil {
		t.Fatal(err)
	}
	got = AbandonCP{}
	query(abandonQuery, &got)
	if reflect.DeepEqual(got, expectedAbandonCP(&a)) || got.Retirements[0].Executions != 1 {
		t.Fatalf("an executed retirement still matched: %+v", got.Retirements)
	}
}

// TestAbandonQueryW5Shape: over the W5 rows (the W2′ install's database:
// the suspended machine with compute released, the checkpoint
// resume_retryable, its one resume retired and disposed with one execution
// each, W5's expired approved policy and no transition row) the snapshot
// equals the W5 shape and the transition snapshot equals
// w5AbandonTransition; a revoked, prepared or unexpired policy, a second
// disposal execution or an incomplete retirement makes it differ.
func TestAbandonQueryW5Shape(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set an isolated AGENTS_CLOUD_TEST_DATABASE_URL with CREATEDB and CREATEROLE")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var random [6]byte
	rand.Read(random[:])
	name := "m3ab5_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skip("test role cannot create a database: ", err)
	}
	defer admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	dbConfig := config.Copy()
	dbConfig.Database = name
	db := stdlib.OpenDB(*dbConfig)
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	query := func(q string, out any) {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := decodeOne(raw, out); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
	}
	replica := func(stmts ...[]any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Skip("seeding needs a superuser test role: ", err)
		}
		for _, s := range stmts {
			if _, err = tx.ExecContext(ctx, s[0].(string), s[1:]...); err != nil {
				t.Fatal(s[0], err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	a := w5Abandon
	// The bound policy expires at 2026-11-23T12:56:04Z; the seeded copy's
	// window is in the past whenever the test runs, so "expired" is read
	// from the clock as at M-B (the bound strings are TestM5W5Abandon*'s).
	a.Policies = append([]AbandonPolicy(nil), w5Abandon.Policies...)
	a.Policies[0].NotBefore, a.Policies[0].ExpiresAt = "2026-01-01T00:00:00Z", "2026-01-01T05:00:00Z"
	p := a.Policies[0]
	policy := `{"version":1,"policy_id":"` + p.ID + `","source_helper_sha256":"` + p.Source + `","target_helper_sha256":"` + p.Target + `","not_before":"` + p.NotBefore + `","expires_at":"` + p.ExpiresAt + `","allow_cgroup_recreation":true,"contract":"same-boot-helper-cgroup-v1"}`
	replica(
		[]any{`INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES($1,'p',$2,'tpl','suspended','suspended',$3,'asg-w3p',1,$4,$5,repeat('9',64))`, a.Machine, a.Node, a.MachineGeneration, a.Owner, a.ResumeOp},
		[]any{`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib,compute_released_at) VALUES($1,'n','p',$2,$3,$4,clock_timestamp())`, a.Machine, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB},
		[]any{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_receipt,resume_operation_id,resume_command,resume_issuer_id) VALUES($1,'p',$2,'n','u',$3,$4,'resume_retryable','{}',clock_timestamp(),'{}','{}','{}',$5,'{}','u')`, a.Checkpoint, a.Machine, a.Owner, a.SuspendOp, a.ResumeOp},
		[]any{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES($1,'p','n',$2)`, a.Checkpoint, a.CheckpointMiB},
		[]any{`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES($1,$2,'p',$3,$4,'u','{}')`, a.ResumeOp, a.Checkpoint, a.Machine, a.Node},
		[]any{`INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command,preparation_request,result,retry_ownership,completed_at) VALUES($1,$2,$3,'u','{}','{}','{}','{"version":2}',clock_timestamp())`, a.Retirement, a.ResumeOp, a.Checkpoint},
		[]any{`INSERT INTO checkpoint_resume_retirement_executions(retirement_operation_id,sequence,execution_sha256,request,execution) VALUES($1,1,repeat('e',64),'{}','{}')`, a.Retirement},
		[]any{`INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command,preparation_request,result,completed_at) VALUES($1,$2,$3,$4,'u','checkpoint_initial',$5,'{}','{}','{}',clock_timestamp())`, a.Disposal, a.Retirement, a.ResumeOp, a.Checkpoint, a.DisposalCopyMiB},
		[]any{`INSERT INTO checkpoint_resume_disposal_executions(disposal_operation_id,sequence,execution_sha256,request,execution) VALUES($1,1,repeat('d',64),'{}','{}')`, a.Disposal},
		[]any{`INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES($1,'u','m5-20261123-policy',$2,$3::jsonb,$4)`, p.ID, p.Pool, policy, p.SHA256},
	)
	want := expectedAbandonCP(&a)
	var got AbandonCP
	query(abandonQuery, &got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("abandon snapshot\n got %+v\nwant %+v", got, want)
	}
	var ts TransitionState
	query(transitionQuery, &ts)
	if ts != w5AbandonTransition {
		t.Fatalf("transition snapshot %+v, want %+v", ts, w5AbandonTransition)
	}
	var cp ControlPlaneState
	query(controlPlaneQuery, &cp)
	if cp.MachinesNotDeleted != 1 || cp.MachineHolds != 1 || cp.CheckpointHolds != 1 || cp.CheckpointsOpen != 1 || cp.SnapshotHolds+cp.PublicationHolds+cp.TransferReferences != 0 {
		t.Fatalf("r3 counts %+v", cp)
	}
	differs := func(what string, apply, undo []any) {
		t.Helper()
		replica(apply)
		got := AbandonCP{}
		query(abandonQuery, &got)
		if reflect.DeepEqual(got, want) {
			t.Fatalf("%s still matched: %+v", what, got)
		}
		replica(undo)
		got = AbandonCP{}
		query(abandonQuery, &got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("restored after %s differs: %+v", what, got)
		}
	}
	differs("an unexpired policy",
		[]any{`UPDATE checkpoint_transition_policies SET policy=jsonb_set(policy,'{expires_at}',to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC' + interval '1 hour','YYYY-MM-DD"T"HH24:MI:SS"Z"'))) WHERE id=$1`, p.ID},
		[]any{`UPDATE checkpoint_transition_policies SET policy=$2::jsonb WHERE id=$1`, p.ID, policy})
	// The expiry is read from the clock, not copied from the row: the same
	// policy with a future expiry reads expired=false.
	replica([]any{`UPDATE checkpoint_transition_policies SET policy=jsonb_set(policy,'{expires_at}',to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC' + interval '1 hour','YYYY-MM-DD"T"HH24:MI:SS"Z"'))) WHERE id=$1`, p.ID})
	got = AbandonCP{}
	query(abandonQuery, &got)
	if len(got.Policies) != 1 || got.Policies[0].Expired {
		t.Fatalf("a policy expiring in an hour reads %+v", got.Policies)
	}
	replica([]any{`UPDATE checkpoint_transition_policies SET policy=$2::jsonb WHERE id=$1`, p.ID, policy})
	differs("a revoked policy",
		[]any{`INSERT INTO checkpoint_transition_policy_revocations(policy_id,issuer_id) VALUES($1,'u')`, p.ID},
		[]any{`DELETE FROM checkpoint_transition_policy_revocations WHERE policy_id=$1`, p.ID})
	differs("a prepared policy",
		[]any{`INSERT INTO checkpoint_transition_preparations(id,issuer_id,request_key,project_id,machine_id,checkpoint_id,node_id,policy_id,artifact_policy_id,evidence,evidence_sha256,expires_at) VALUES(repeat('a',32),'u','k','p',$2,$3,'n',$1,'ap','{}',repeat('b',64),clock_timestamp()+interval '5 minutes')`, p.ID, a.Machine, a.Checkpoint},
		[]any{`DELETE FROM checkpoint_transition_preparations WHERE policy_id=$1`, p.ID})
	differs("a second disposal execution",
		[]any{`INSERT INTO checkpoint_resume_disposal_executions(disposal_operation_id,sequence,execution_sha256,request,execution) VALUES($1,2,repeat('c',64),'{}','{}')`, a.Disposal},
		[]any{`DELETE FROM checkpoint_resume_disposal_executions WHERE disposal_operation_id=$1 AND sequence=2`, a.Disposal})
	differs("an incomplete retirement",
		[]any{`UPDATE checkpoint_resume_retirements SET result=NULL,retry_ownership=NULL,completed_at=NULL WHERE operation_id=$1`, a.Retirement},
		[]any{`UPDATE checkpoint_resume_retirements SET result='{}',retry_ownership='{"version":2}',completed_at=clock_timestamp() WHERE operation_id=$1`, a.Retirement})
	differs("an incomplete disposal",
		[]any{`UPDATE checkpoint_resume_disposals SET result=NULL,completed_at=NULL WHERE operation_id=$1`, a.Disposal},
		[]any{`UPDATE checkpoint_resume_disposals SET result='{}',completed_at=clock_timestamp() WHERE operation_id=$1`, a.Disposal})
	differs("compute held",
		[]any{`UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1`, a.Machine},
		[]any{`UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, a.Machine})
}

// TestAbandonQueryW3ppShape: the W3″ rows (holds-g 16:41:25Z: the machine
// desired suspended and observed running on its create operation, its
// reservation with nothing released, the checkpoint suspending with its
// command issued and no receipt, its reservation) read as the bound shape on
// the migrated schema, and as w3ppAbandonTransition; a suspend receipt, a
// released reservation, an abort, a resume attempt or a second checkpoint
// differs.
func TestAbandonQueryW3ppShape(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set an isolated AGENTS_CLOUD_TEST_DATABASE_URL with CREATEDB and CREATEROLE")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var random [6]byte
	rand.Read(random[:])
	name := "m3ab3_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skip("test role cannot create a database: ", err)
	}
	defer admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	dbConfig := config.Copy()
	dbConfig.Database = name
	db := stdlib.OpenDB(*dbConfig)
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	query := func(q string, out any) {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := decodeOne(raw, out); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
	}
	replica := func(stmts ...[]any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Skip("seeding needs a superuser test role: ", err)
		}
		for _, s := range stmts {
			if _, err = tx.ExecContext(ctx, s[0].(string), s[1:]...); err != nil {
				t.Fatal(s[0], err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	a := w3ppAbandon
	replica(
		[]any{`INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES($1,'p',$2,'tpl','suspended','running',$3,'892348997a376fedcc61cd84455fa350',1,$4,$4,repeat('9',64))`, a.Machine, a.Node, a.MachineGeneration, a.Owner},
		[]any{`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,'n','p',$2,$3,$4)`, a.Machine, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB},
		[]any{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command) VALUES($1,'p',$2,'n','u',$3,$4,'suspending','{}',clock_timestamp(),'{}',$5::jsonb)`, a.Checkpoint, a.Machine, a.Owner, a.SuspendOp, a.SuspendCommand},
		[]any{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES($1,'p','n',$2)`, a.Checkpoint, a.CheckpointMiB},
	)
	want := expectedAbandonCP(&a)
	var got AbandonCP
	query(abandonQuery, &got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("abandon snapshot\n got %+v\nwant %+v", got, want)
	}
	var ts TransitionState
	query(transitionQuery, &ts)
	if ts != w3ppAbandonTransition {
		t.Fatalf("transition snapshot %+v, want %+v", ts, w3ppAbandonTransition)
	}
	var cp ControlPlaneState
	query(controlPlaneQuery, &cp)
	if cp.MachinesNotDeleted != 1 || cp.MachineHolds != 1 || cp.CheckpointHolds != 1 || cp.CheckpointsOpen != 1 || cp.SnapshotHolds+cp.PublicationHolds+cp.TransferReferences != 0 {
		t.Fatalf("r3 counts %+v", cp)
	}
	differs := func(what string, apply, undo []any) {
		t.Helper()
		replica(apply)
		got := AbandonCP{}
		query(abandonQuery, &got)
		if reflect.DeepEqual(got, want) {
			t.Fatalf("%s still matched: %+v", what, got)
		}
		replica(undo)
		got = AbandonCP{}
		query(abandonQuery, &got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("restored after %s differs: %+v", what, got)
		}
	}
	differs("a suspend receipt",
		[]any{`UPDATE machine_checkpoints SET suspend_receipt='{}' WHERE id=$1`, a.Checkpoint},
		[]any{`UPDATE machine_checkpoints SET suspend_receipt=NULL WHERE id=$1`, a.Checkpoint})
	differs("the checkpoint suspended",
		[]any{`UPDATE machine_checkpoints SET state='suspended' WHERE id=$1`, a.Checkpoint},
		[]any{`UPDATE machine_checkpoints SET state='suspending' WHERE id=$1`, a.Checkpoint})
	differs("the machine observed suspended",
		[]any{`UPDATE machines SET observed_state='suspended' WHERE id=$1`, a.Machine},
		[]any{`UPDATE machines SET observed_state='running' WHERE id=$1`, a.Machine})
	differs("compute released",
		[]any{`UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, a.Machine},
		[]any{`UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1`, a.Machine})
	differs("an abort issued",
		// The schema pairs the operation with its command (0037's check).
		[]any{`UPDATE machine_checkpoints SET abort_operation_id=repeat('a',32), abort_command='{}' WHERE id=$1`, a.Checkpoint},
		[]any{`UPDATE machine_checkpoints SET abort_operation_id=NULL, abort_command=NULL WHERE id=$1`, a.Checkpoint})
	differs("a resume attempt",
		[]any{`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES(repeat('b',32),$1,'p',$2,$3,'u','{}')`, a.Checkpoint, a.Machine, a.Node},
		[]any{`DELETE FROM checkpoint_resume_attempts WHERE operation_id=repeat('b',32)`})
	differs("a released checkpoint reservation",
		// The schema pairs the release with its receipt (0034's check).
		[]any{`UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(), release_receipt='{}' WHERE checkpoint_id=$1`, a.Checkpoint},
		[]any{`UPDATE machine_checkpoint_reservations SET released_at=NULL, release_receipt=NULL WHERE checkpoint_id=$1`, a.Checkpoint})
}

// TestAbandonQueryW3ppColdShape: after the lab host's reset the database is
// the one M-C r2 left (m5-obs-reboot holds-a, 12:43:50Z: the W3″ rows
// unchanged, the node Revoked by M5-H7 at 08:31:02Z, no new row). The
// post-reset shape reads it with the same queries: the open rows equal its
// expected snapshot (the same as w3pp-e4's), the counts its transition, r3's
// holds 1/1/1 with the one node Revoked; a new row of any kind, a suspend
// receipt, a cold recovery or a release differs.
func TestAbandonQueryW3ppColdShape(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set an isolated AGENTS_CLOUD_TEST_DATABASE_URL with CREATEDB and CREATEROLE")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var random [6]byte
	rand.Read(random[:])
	name := "m3ab4_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skip("test role cannot create a database: ", err)
	}
	defer admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	dbConfig := config.Copy()
	dbConfig.Database = name
	db := stdlib.OpenDB(*dbConfig)
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	query := func(q string, out any) {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := decodeOne(raw, out); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
	}
	replica := func(stmts ...[]any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Skip("seeding needs a superuser test role: ", err)
		}
		for _, s := range stmts {
			if _, err = tx.ExecContext(ctx, s[0].(string), s[1:]...); err != nil {
				t.Fatal(s[0], err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	a := w3ppColdAbandon
	replica(
		[]any{`INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,revoked_at) VALUES($1,'lab','Revoked','1',decode(repeat('ab',32),'hex'),clock_timestamp()-interval '5 hours',clock_timestamp()-interval '4 hours',clock_timestamp()-interval '4 hours')`, a.Node},
		[]any{`INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES($1,'p',$2,'tpl','suspended','running',$3,'892348997a376fedcc61cd84455fa350',1,$4,$4,repeat('9',64))`, a.Machine, a.Node, a.MachineGeneration, a.Owner},
		[]any{`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,$2,'p',$3,$4,$5)`, a.Machine, a.Node, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB},
		[]any{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command) VALUES($1,'p',$2,$3,'u',$4,$5,'suspending','{}',clock_timestamp(),'{}',$6::jsonb)`, a.Checkpoint, a.Machine, a.Node, a.Owner, a.SuspendOp, a.SuspendCommand},
		[]any{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES($1,'p',$2,$3)`, a.Checkpoint, a.Node, a.CheckpointMiB},
	)
	want := expectedAbandonCP(&a)
	if !reflect.DeepEqual(want, expectedAbandonCP(&w3ppAbandon)) {
		t.Fatal("the post-reset shape expects other rows than w3pp-e4")
	}
	var got AbandonCP
	query(abandonQuery, &got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("abandon snapshot\n got %+v\nwant %+v", got, want)
	}
	var ts TransitionState
	query(transitionQuery, &ts)
	if ts != a.Transition || ts != w3ppAbandonTransition {
		t.Fatalf("transition snapshot %+v", ts)
	}
	var cp ControlPlaneState
	query(controlPlaneQuery, &cp)
	if cp.MachinesNotDeleted != 1 || cp.MachineHolds != 1 || cp.CheckpointHolds != 1 || cp.CheckpointsOpen != 1 || cp.SnapshotHolds+cp.PublicationHolds+cp.TransferReferences != 0 ||
		len(cp.Nodes) != 1 || cp.Nodes[0].ID != a.Node || cp.Nodes[0].State != "Revoked" || !cp.Nodes[0].Revoked {
		t.Fatalf("r3 counts and nodes %+v", cp)
	}
	differs := func(what string, apply, undo []any) {
		t.Helper()
		replica(apply)
		got := AbandonCP{}
		query(abandonQuery, &got)
		var ts TransitionState
		query(transitionQuery, &ts)
		if reflect.DeepEqual(got, want) && ts == w3ppAbandonTransition {
			t.Fatalf("%s still matched: %+v %+v", what, got, ts)
		}
		replica(undo)
		got = AbandonCP{}
		query(abandonQuery, &got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("restored after %s differs: %+v", what, got)
		}
	}
	differs("a suspend receipt",
		[]any{`UPDATE machine_checkpoints SET suspend_receipt='{}' WHERE id=$1`, a.Checkpoint},
		[]any{`UPDATE machine_checkpoints SET suspend_receipt=NULL WHERE id=$1`, a.Checkpoint})
	// One active checkpoint per machine (the schema's machine_checkpoint_active):
	// a second one is another machine's.
	replica([]any{`INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES(repeat('e',32),'p',$1,'tpl','deleted','deleted',1,repeat('f',32),1,repeat('a',32),repeat('a',32),repeat('9',64))`, a.Node})
	differs("a second checkpoint",
		[]any{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command) VALUES(repeat('c',32),'p',repeat('e',32),$1,'u',repeat('a',32),repeat('d',32),'suspending','{}',clock_timestamp(),'{}','{}'::jsonb)`, a.Node},
		[]any{`DELETE FROM machine_checkpoints WHERE id=repeat('c',32)`})
	replica([]any{`DELETE FROM machines WHERE id=repeat('e',32)`})
	differs("a cold recovery",
		[]any{`INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,source_disk_mib) VALUES(repeat('7',32),$1,'p',$2,$3,'u','{}',3072)`, a.Checkpoint, a.Machine, a.Node},
		[]any{`DELETE FROM machine_checkpoint_cold_recoveries WHERE operation_id=repeat('7',32)`})
	differs("the machine reservation released",
		[]any{`UPDATE machine_reservations SET released_at=clock_timestamp() WHERE machine_id=$1`, a.Machine},
		[]any{`UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1`, a.Machine})
	differs("a resume attempt",
		[]any{`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES(repeat('b',32),$1,'p',$2,$3,'u','{}')`, a.Checkpoint, a.Machine, a.Node},
		[]any{`DELETE FROM checkpoint_resume_attempts WHERE operation_id=repeat('b',32)`})
	differs("a second machine",
		[]any{`INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES(repeat('e',32),'p',$1,'tpl','running','running',1,repeat('f',32),1,repeat('a',32),repeat('a',32),repeat('9',64))`, a.Node},
		[]any{`DELETE FROM machines WHERE id=repeat('e',32)`})
}
