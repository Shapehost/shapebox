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

// TestAbandonQueryW5pppShape: over the W5‴ rows exactly as holds-i5stop and
// holds-close printed them (the W2‴ install's database ac_m5_fb8193ae1888:
// the machine running/resuming on the transition, its reservation unreleased,
// the checkpoint transitioning with its suspend receipt and reservation,
// W3‴'s resume retired and disposed with one execution each, the
// transition's resume attempt with its 3,648 MiB copy hold, W5‴'s policy,
// its accepted preparation, the admitted attempt with its launch preparation
// issued, and its one grant; every window in the past, as at M-D) the
// snapshot equals the transitioning shape, the transition snapshot equals
// w5pppAbandonTransition, and r3's counts are the abandon holds. Each later
// row a settlement or a cancel would add (a terminal, a cancellation, an
// owner observation, a second grant, a result), and an unexpired grant, make
// it differ. The rows are seeded with triggers and foreign keys off: only the
// reading predicates are under test.
func TestAbandonQueryW5pppShape(t *testing.T) {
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
	name := "m3abd_" + hex.EncodeToString(random[:])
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
	a := w5pppAbandon
	l := *w5pppAbandon.Launch
	// The bound policy expires at 2026-11-30T21:17:13Z; M-D plans after it.
	// The seeded copy's window is in the past whenever the test runs, so
	// "expired" is read from the clock as at M-D.
	a.Policies = append([]AbandonPolicy(nil), w5pppAbandon.Policies...)
	a.Policies[0].NotBefore, a.Policies[0].ExpiresAt = "2026-01-01T00:00:00Z", "2026-01-01T04:00:00Z"
	p := a.Policies[0]
	policy := `{"version":1,"policy_id":"` + p.ID + `","source_helper_sha256":"` + p.Source + `","target_helper_sha256":"` + p.Target + `","not_before":"` + p.NotBefore + `","expires_at":"` + p.ExpiresAt + `","allow_cgroup_recreation":true,"contract":"same-boot-helper-cgroup-v1"}`
	past := "2026-01-01T03:00:00Z"
	rows := [][]any{
		{`INSERT INTO machines(id,project_id,node_id,template_id,desired_state,observed_state,generation,assignment_id,assignment_epoch,operation_id,current_operation_id,node_generation_sha256) VALUES($1,'p',$2,'tpl','running','resuming',$3,'asg-w5ppp',1,$4,$5,repeat('9',64))`, a.Machine, a.Node, a.MachineGeneration, a.Owner, l.Op},
		{`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,'n','p',$2,$3,$4)`, a.Machine, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB},
		{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_receipt,resume_operation_id,resume_command,resume_issuer_id) VALUES($1,'p',$2,'n','u',$3,$4,'transitioning','{}',clock_timestamp(),'{}','{}','{}',$5,'{}','u')`, a.Checkpoint, a.Machine, a.Owner, a.SuspendOp, l.Op},
		{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES($1,'p','n',$2)`, a.Checkpoint, a.CheckpointMiB},
		// W3‴'s F.3 resume, retired at F.4 and disposed at F.5.
		{`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES($1,$2,'p',$3,$4,'u','{}')`, a.ResumeOp, a.Checkpoint, a.Machine, a.Node},
		{`INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command,preparation_request,result,retry_ownership,completed_at) VALUES($1,$2,$3,'u','{}','{}','{}','{"version":2}',clock_timestamp())`, a.Retirement, a.ResumeOp, a.Checkpoint},
		{`INSERT INTO checkpoint_resume_retirement_executions(retirement_operation_id,sequence,execution_sha256,request,execution) VALUES($1,1,repeat('e',64),'{}','{}')`, a.Retirement},
		{`INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command,preparation_request,result,completed_at) VALUES($1,$2,$3,$4,'u','checkpoint_initial',$5,'{}','{}','{}',clock_timestamp())`, a.Disposal, a.Retirement, a.ResumeOp, a.Checkpoint, a.DisposalCopyMiB},
		{`INSERT INTO checkpoint_resume_disposal_executions(disposal_operation_id,sequence,execution_sha256,request,execution) VALUES($1,1,repeat('d',64),'{}','{}')`, a.Disposal},
		// W5‴: I.1's policy, I.3's accepted preparation, I.4's admission
		// (the transition's resume attempt and its transition attempt), I.5's
		// launch preparation and grant.
		{`INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES($1,'u','m5-20261130-policy',$2,$3::jsonb,$4)`, p.ID, p.Pool, policy, p.SHA256},
		{`INSERT INTO checkpoint_transition_preparations(id,issuer_id,request_key,project_id,machine_id,checkpoint_id,node_id,policy_id,artifact_policy_id,evidence,evidence_sha256,created_at,expires_at) VALUES($1,'u','m5-20261130-prepare','p',$2,$3,$4,$5,$6,'{}',$7,$8::timestamptz - interval '9 minutes',$8::timestamptz)`,
			l.Preparation, a.Machine, a.Checkpoint, a.Node, p.ID, l.ArtifactPolicy, l.PreparationEvidence, past},
		{`INSERT INTO checkpoint_transition_preparation_acceptances(preparation_id) VALUES($1)`, l.Preparation},
		{`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) VALUES($1,$2,'p',$3,$4,'u','{}',$5)`, l.Op, a.Checkpoint, a.Machine, a.Node, l.CopyMiB},
		{`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id,preparation_request,admitted_from) VALUES($1,$2,$3,$4,$5::jsonb,'{"state":"resume_retryable"}')`,
			l.Op, l.Preparation, p.ID, l.TransitionID, `{"expires_at":"` + past + `"}`},
		{`INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,$2,'{}',$3::timestamptz - interval '30 seconds',$3::timestamptz)`, l.Op, l.Grant, past},
		// The node's command receipts: the create's and W3‴'s F.3 resume's
		// (not transition attempts: not in the snapshot) and the transition's.
		{`INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5)`, a.Owner, a.Machine, "a467fbf5afa44d40c8d74a95d6f58d87", a.Node, "3c6da3bf0a4625cb22de85f72655466a8c547d2ec7f57322cb1d7c126fed7ed2"},
		{`INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5)`, a.ResumeOp, a.Machine, "ff369ed40b423bf7fb8f417a1319b2bf", a.Node, "45328a8566e3977f06a61a543c43cf05a3c46d6718d9f9f6c2ace4c505fd03dd"},
		{`INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5)`, l.Op, a.Machine, l.Assignment, a.Node, l.CommandSHA256},
	}
	commit := func(stmts ...[]any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			tx.Rollback()
			t.Skip("seeding needs a superuser test role: ", err)
		}
		for _, s := range stmts {
			if _, err = tx.ExecContext(ctx, s[0].(string), s[1:]...); err != nil {
				tx.Rollback()
				t.Fatal(s[0], err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	commit(rows...)
	want := expectedAbandonCP(&a)
	var got AbandonCP
	query(abandonQuery, &got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("abandon snapshot\n got %+v\nwant %+v", got, want)
	}
	var ts TransitionState
	query(transitionQuery, &ts)
	if ts != w5pppAbandonTransition {
		t.Fatalf("transition snapshot %+v, want %+v", ts, w5pppAbandonTransition)
	}
	if err := transitionCanceled(ts); err != nil {
		t.Fatal(err)
	}
	var cp ControlPlaneState
	query(controlPlaneQuery, &cp)
	if cp.MachinesNotDeleted != 1 || cp.MachineHolds != 1 || cp.CheckpointHolds != 1 || cp.CheckpointsOpen != 1 || cp.SnapshotHolds+cp.PublicationHolds+cp.TransferReferences != 0 {
		t.Fatalf("r3 counts %+v", cp)
	}
	// Each later row makes the open rows (or the counts) differ. The reads run
	// inside the seeding transaction, which is rolled back after each case.
	for name, stmt := range map[string][]any{
		"a terminal (never_launched)":             {`INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES(repeat('7',32),$1,'never_launched','u','{}')`, l.Op},
		"a G18 cancellation":                      {`INSERT INTO checkpoint_transition_cancellations(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,acknowledgement,record) VALUES(repeat('6',32),$1,$2,'u',repeat('c',64),'closed_unrun','{}')`, l.Op, a.Checkpoint},
		"an owner observation":                    {`INSERT INTO checkpoint_transition_owner_observations(challenge_id,resume_operation_id,issuer_id,preparation_request) VALUES(repeat('5',32),$1,'u','{}')`, l.Op},
		"a second grant":                          {`INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,repeat('4',64),'{}',clock_timestamp() - interval '1 hour',clock_timestamp() - interval '1 hour' + interval '20 seconds')`, l.Op},
		"an unexpired grant":                      {`UPDATE checkpoint_transition_execution_grants SET authorized_at=clock_timestamp(), expires_at=clock_timestamp() + interval '20 seconds' WHERE operation_id=$1`, l.Op},
		"a transition result":                     {`UPDATE checkpoint_transition_attempts SET result='{}', completed_at=clock_timestamp() WHERE operation_id=$1`, l.Op},
		"an unexpired launch prep":                {`UPDATE checkpoint_transition_attempts SET preparation_request=jsonb_build_object('expires_at',(clock_timestamp() + interval '1 hour')::text) WHERE operation_id=$1`, l.Op},
		"the copy released":                       {`INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt) VALUES($1,$2,repeat('3',32),3648,'{}')`, l.Op, a.Checkpoint},
		"no command receipt":                      {`DELETE FROM machine_command_receipts WHERE operation_id=$1`, l.Op},
		"another command digest":                  {`UPDATE machine_command_receipts SET command_sha256=repeat('e',64) WHERE operation_id=$1`, l.Op},
		"a resume receipt":                        {`UPDATE checkpoint_resume_attempts SET resume_receipt='{}' WHERE operation_id=$1`, l.Op},
		"the checkpoint back to resume_retryable": {`UPDATE machine_checkpoints SET state='resume_retryable' WHERE id=$1`, a.Checkpoint},
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, &sql.TxOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				t.Skip("needs a superuser test role: ", err)
			}
			if _, err = tx.ExecContext(ctx, stmt[0].(string), stmt[1:]...); err != nil {
				t.Fatal(stmt[0], err)
			}
			read := func(q string, out any) {
				var raw []byte
				if err := tx.QueryRowContext(ctx, q).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if err := decodeOne(raw, out); err != nil {
					t.Fatalf("%v: %s", err, raw)
				}
			}
			var got AbandonCP
			read(abandonQuery, &got)
			var ts TransitionState
			read(transitionQuery, &ts)
			// The open rows themselves must differ: the counts are a second,
			// independent check.
			if reflect.DeepEqual(got, want) {
				t.Fatalf("%s left the bound open rows unchanged (counts %+v)", name, ts)
			}
		})
	}
}
