//go:build integration && linux

package m3teardown

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/migrations"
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
	var cat DatabaseCatalog
	query(admin, catalogSQL()[:len(catalogSQL())-2], &cat)
	if cat.DatabaseExists || cat.RoleExists || cat.Connections != 0 || len(cat.RoleDatabases) != 0 {
		t.Fatalf("catalog for absent names %+v", cat)
	}
}
