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

	"github.com/ccycv/agents-cloud/migrations"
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
