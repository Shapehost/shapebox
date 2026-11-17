//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/migrations"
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

	tx, err := beginReadOnly(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO "+schema+".projects(id,name) VALUES('p','P')"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatal("read-only transaction accepted a write", err)
	}
}
