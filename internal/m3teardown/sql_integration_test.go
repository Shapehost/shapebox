//go:build integration && linux

package m3teardown

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestStateQueriesAgainstMigratedSchema runs the fixed read-only SQL that the
// host adapter sends through psql against a freshly migrated database, so
// every table and column it names exists and the JSON decodes strictly.
func TestStateQueriesAgainstMigratedSchema(t *testing.T) {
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
	name := "m3td_" + hex.EncodeToString(random[:])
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
	query := func(conn *sql.DB, q string, out any) {
		t.Helper()
		var raw []byte
		if err := conn.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := decodeOne(raw, out); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, controlPlaneQuery).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	var cp ControlPlaneState
	if err = decodeOne(raw, &cp); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if !cp.SchemaMigrationsComplete || cp.PublicTables < 50 || cp.Nodes == nil || len(cp.Nodes) != 0 || cp.MachinesNotDeleted != 0 {
		t.Fatalf("unexpected empty-schema state %+v", cp)
	}
	// A node row decodes into the exact shape plan compares.
	if _, err = db.ExecContext(ctx, `INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,revoked_at) VALUES($1,'lab','Revoked','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, ReservedNodeID); err != nil {
		t.Fatal(err)
	}
	query(db, controlPlaneQuery, &cp)
	if len(cp.Nodes) != 1 || cp.Nodes[0] != (NodeRow{ReservedNodeID, NodePool, "Revoked", true}) {
		t.Fatalf("node row %+v", cp.Nodes)
	}
	// r4's transition snapshot: strict decode on the migrated schema, then
	// the 0068 counts over seeded rows. The rows are written with triggers
	// (and so foreign keys) disabled: only the counting predicates are under
	// test here; the cancellation protocol itself is internal/machines'.
	var ts TransitionState
	query(db, transitionQuery, &ts)
	if ts != (TransitionState{}) {
		t.Fatalf("empty-schema transition state %+v", ts)
	}
	seed, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = seed.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		seed.Rollback()
		t.Skip("seeding the 0068 rows needs a superuser test role: ", err)
	}
	h := func(c string, n int) string { return strings.Repeat(c, n) }
	for _, q := range []string{
		`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id,result,completed_at) VALUES('done','prep-done','pol','` + h("a", 32) + `','{}',clock_timestamp())`,
		`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id) VALUES('canceled','prep-canceled','pol','` + h("b", 32) + `')`,
		`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id) VALUES('open','prep-open','pol','` + h("c", 32) + `')`,
		`INSERT INTO checkpoint_transition_cancellations(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,acknowledgement,record) VALUES('cancel','canceled','cp','u','` + h("d", 64) + `','closed_unrun','{}')`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('canceled','m','n','asg-1',2,1,'g')`,
		`UPDATE machine_incarnations SET transition_canceled_at=clock_timestamp() WHERE operation_id='canceled'`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('live','m','n','asg-2',2,1,'g')`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('source','m','n','asg-3',1,1,'g')`,
	} {
		if _, err = seed.ExecContext(ctx, q); err != nil {
			seed.Rollback()
			t.Fatal(q, err)
		}
	}
	if err = seed.Commit(); err != nil {
		t.Fatal(err)
	}
	ts = TransitionState{}
	query(db, transitionQuery, &ts)
	want := TransitionState{TransitionAttempts: 3, TransitionAttemptsOpen: 2, TransitionCancellations: 1, IncarnationsCanceled: 1}
	if ts != want {
		t.Fatalf("seeded transition state %+v, want %+v", ts, want)
	}
	if transitionCanceled(ts) == nil || transitionSettled(ts) == nil {
		t.Fatal("a seeded cancellation and open attempt were accepted")
	}
	var cat DatabaseCatalog
	query(admin, catalogSQL()[:len(catalogSQL())-2], &cat)
	if cat.DatabaseExists || cat.RoleExists || cat.Connections != 0 || len(cat.RoleDatabases) != 0 {
		t.Fatalf("catalog for absent names %+v", cat)
	}
}
