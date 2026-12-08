//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestObservationRunsReadOnlyAgainstMigratedSchema runs the real SQL against the
// current migrations and proves the tool's only transaction refuses writes.
func TestObservationRunsReadOnlyAgainstMigratedSchema(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var random [6]byte
	_, _ = rand.Read(random[:])
	schema := "node_smoke_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	migrateCfg := cfg.Copy()
	migrateCfg.RuntimeParams["search_path"] = schema
	migrated := stdlib.OpenDB(*migrateCfg)
	defer migrated.Close()
	requireAdminUntagged(t, ctx, admin, schema)
	if err = migrations.Apply(ctx, migrated); err != nil {
		t.Fatal(err)
	}
	// The observer connects without a search path; every relation is schema-qualified.
	readerCfg := cfg.Copy()
	readerCfg.RuntimeParams["default_transaction_read_only"] = "on"
	reader := stdlib.OpenDB(*readerCfg)
	defer reader.Close()

	_, r, _ := fixture(t)
	s, err := query(ctx, reader, schema, d03, r)
	if err != nil {
		t.Fatal(err)
	}
	if s.TransactionReadOnly != "on" || s.TransactionIsolation != "repeatable read" || s.Cleanup != nil || s.PeerDeletion != nil || len(s.Machines) != 0 || s.UnreleasedMachineReservations != 0 || s.Database == "" || s.ObservedAt == "" {
		t.Fatalf("snapshot %+v", s)
	}
	if _, err = evaluate(s, []byte("{}"), r, d03); err == nil {
		t.Fatal("empty schema accepted")
	}
	if _, err = query(ctx, reader, "public; DROP TABLE x", d03, r); err == nil {
		t.Fatal("unchecked schema accepted")
	}

	populate(t, ctx, admin, schema)
	s, err = query(ctx, reader, schema, d03p(t), r)
	if err != nil {
		t.Fatal(err)
	}
	observation, _ := json.Marshal(s)
	a, err := evaluate(s, observation, r, d03p(t))
	if err != nil {
		t.Fatalf("populated schema rejected: %v", err)
	}
	if a.CleanupSHA256 != r.CleanupSHA256 || a.PeerDeleteSHA256 != r.PeerDeleteSHA256 || !a.PrimaryDeleted || !a.PeerDeleted {
		t.Fatalf("acceptance %+v", a)
	}
	// A hold anywhere in the schema, or a third machine on the resume, is refused.
	type refusal struct{ q, want string }
	for name, c := range map[string]refusal{
		"machine hold":    {`INSERT INTO %[1]s.machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('other-machine','n','p',1,1,1)`, "holds remain"},
		"checkpoint hold": {`INSERT INTO %[1]s.machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES('ffffffffffffffffffffffffffffffff','p','n',1)`, "holds remain"},
		"third machine":   {`INSERT INTO %[1]s.machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) VALUES('third-machine','p','t','op-third','a-third','n',repeat('a',64),1,1,'deleted','deleted','` + d03p(t).Resume + `')`, "unexpected machine"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := admin.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for _, stmt := range []string{`SET LOCAL session_replication_role=replica`, fmt.Sprintf(c.q, schema)} {
				if _, err = tx.ExecContext(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			defer admin.ExecContext(context.Background(), fmt.Sprintf(`DELETE FROM %[1]s.machine_reservations WHERE machine_id='other-machine'; DELETE FROM %[1]s.machine_checkpoint_reservations WHERE checkpoint_id='ffffffffffffffffffffffffffffffff'; SET session_replication_role=replica; DELETE FROM %[1]s.machines WHERE id='third-machine'; SET session_replication_role=DEFAULT`, schema))
			bad, err := query(ctx, reader, schema, d03p(t), r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = evaluate(bad, []byte("{}"), r, d03p(t)); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatal("not refused for", c.want, err)
			}
		})
		if s, err = query(ctx, reader, schema, d03p(t), r); err != nil {
			t.Fatal(err)
		}
		if _, err = evaluate(s, []byte("{}"), r, d03p(t)); err != nil {
			t.Fatal("fixture not restored after", name, err)
		}
	}

	tx, err := beginReadOnly(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO "+schema+".projects(id,name) VALUES('p','P')"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatal("read-only transaction accepted a write", err)
	}
}

func d03p(t *testing.T) pins { _, _, p := fixture(t); return p }

// populate stores the fixture's typed receipts and released machines the way the
// CP does, as jsonb and bytea, with foreign-key triggers suspended so only the
// rows the observer reads are needed. The observer must then re-derive both digests.
func populate(t *testing.T, ctx context.Context, admin *sql.DB, schema string) {
	t.Helper()
	s, r, p := fixture(t)
	conn, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	stmts := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO %[1]s.operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,'p','cleanup','k-cleanup',sha256('c'::bytea),'{}','succeeded'),($2,'p','delete','k-delete',sha256('d'::bytea),'{}','succeeded'),($3,'p','resume','k-resume',sha256('r'::bytea),'{}','pending')`, []any{r.CleanupOperationID, r.PeerDeleteOperationID, p.Resume}},
		{`INSERT INTO %[1]s.machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) VALUES('primary-machine','p','t','op-primary','a-primary','n',repeat('a',64),1,1,'deleted','deleted',$1),('peer-machine','p','t',$2,'a-peer','n',repeat('a',64),1,1,'deleted','deleted',$2)`, []any{p.Resume, p.PeerOriginal}},
		{`INSERT INTO %[1]s.machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib,released_at,compute_released_at) VALUES('primary-machine','n','p',1,1,1,now(),now()),('peer-machine','n','p',1,1,1,now(),now())`, nil},
		{`INSERT INTO %[1]s.machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES($1,'p','primary-machine','n','u','op-source','op-suspend','retired','{}',now())`, []any{p.Checkpoint}},
		{`INSERT INTO %[1]s.machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib,released_at,release_receipt) VALUES($1,'p','n',1,now(),'{}')`, []any{p.Checkpoint}},
		{`INSERT INTO %[1]s.machine_deletions(machine_id,operation_id,create_operation_id,node_id,command_sha256,completed_at,receipt_sha256,runtime_receipt,completion) VALUES('peer-machine',$1,$2,'n',$3,now(),decode($4,'hex'),$5::jsonb,'{}')`, []any{r.PeerDeleteOperationID, p.PeerOriginal, p.PeerCommand, *s.PeerDeletion.ReceiptSHA256, string(s.PeerDeletion.RuntimeReceipt)}},
		{`INSERT INTO %[1]s.checkpoint_ordinary_resume_cleanups(operation_id,disposal_operation_id,resume_operation_id,checkpoint_id,issuer_id,amounts,command,result,completed_at) VALUES($1,'op-disposal',$2,$3,'u','{}','{}',$4::jsonb,now())`, []any{r.CleanupOperationID, p.Resume, p.Checkpoint, string(s.Cleanup.Result)}},
	}
	for _, stmt := range stmts {
		if _, err = tx.ExecContext(ctx, fmt.Sprintf(stmt.q, schema), stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// requireAdminUntagged fails when a connection the admin pool dials now
// carries the fixture pool's search_path or application_name. stdlib.OpenDB
// keeps the ConnConfig's RuntimeParams map and dials lazily, so a fixture
// configuration that is not its own Copy leaks into later admin connections.
// The admin pool has dialed at most one connection so far, so the second
// checkout is dialed here, after the fixture's parameters were set.
func requireAdminUntagged(t *testing.T, ctx context.Context, admin *sql.DB, schema string) {
	t.Helper()
	held, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fresh, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	var application, searchPath string
	if err = fresh.QueryRowContext(ctx, `SELECT current_setting('application_name'), current_setting('search_path')`).Scan(&application, &searchPath); err != nil {
		t.Fatal(err)
	}
	if application == schema || searchPath == schema {
		t.Fatalf("admin pool carries the fixture pool's parameters: application_name=%q search_path=%q", application, searchPath)
	}
}
