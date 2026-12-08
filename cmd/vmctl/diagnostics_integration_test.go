//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/migrations"
)

func TestDiagnosticsPostgreSQLExcludesTenantData(t *testing.T) {
	raw := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("requires disposable loopback PostgreSQL")
	}
	if !guardedRecoveryTestDSN(raw) {
		t.Fatal("requires effective loopback agents_cloud_test database")
	}
	parsed, err := pgx.ParseConfig(raw)
	if err != nil {
		t.Fatal("invalid fixture DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal("open fixture database")
	}
	defer admin.Close()
	var random [12]byte
	rand.Read(random[:])
	schema := "cli_diagnostics_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal("create owned fixture schema")
	}
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error("drop owned fixture schema failed")
		}
	}()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal("parse fixture DSN")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal("open owned fixture")
	}
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-` + diagnosticsSentinel + `','lab','1',decode(repeat('aa',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,observed_state,status) VALUES
 (repeat('a',32),'project-` + diagnosticsSentinel + `','machine.create','idem-` + diagnosticsSentinel + `',decode(repeat('a',64),'hex'),'{"env":"` + diagnosticsSentinel + `"}','{"stdout":"` + diagnosticsSentinel + `"}','succeeded'),
 (repeat('b',32),'admin:user-` + diagnosticsSentinel + `','admin.user.` + diagnosticsSentinel + `','k',decode(repeat('a',64),'hex'),'{}',NULL,'succeeded')`,
	} {
		if _, err = db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	path := writeDiagnosticsConfig(t, u.String())
	var out bytes.Buffer
	if err = run([]string{"diagnostics", "--config", path, "--operations", "10"}, &out); err != nil {
		t.Fatal(err)
	}
	assertNoDiagnosticsSecrets(t, out.String(), parsed.Password, schema)
	var bundle struct {
		Database map[string]string `json:"database"`
		Release  struct {
			SecurityEpoch *int `json:"security_epoch"`
			SecurityFloor *int `json:"security_floor"`
		} `json:"release"`
		Aggregates *struct {
			Operations []map[string]any `json:"operations"`
			Nodes      []map[string]any `json:"nodes"`
		} `json:"aggregates"`
		Recent []map[string]any `json:"recent_operations"`
	}
	if err = json.Unmarshal(out.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Database["status"] != "reachable" || bundle.Database["schema"] != "current" || bundle.Database["server_version"] == "unknown" {
		t.Fatalf("database section: %v", bundle.Database)
	}
	// REL-05 A3: both epochs, the compiled one and the CP floor.
	if bundle.Release.SecurityEpoch == nil || *bundle.Release.SecurityEpoch != securityepoch.Current || bundle.Release.SecurityFloor == nil || *bundle.Release.SecurityFloor != securityepoch.Current {
		t.Fatalf("release section:\n%s", out.String())
	}
	if bundle.Aggregates == nil || len(bundle.Aggregates.Operations) != 2 || len(bundle.Recent) != 2 {
		t.Fatalf("aggregates or recent operations missing:\n%s", out.String())
	}
	for _, r := range bundle.Recent {
		if len(r) != 5 || (r["type"] != "machine.create" && r["type"] != "admin") {
			t.Fatalf("recent operation exposes unexpected fields: %v", r)
		}
	}
	if strings.Contains(out.String(), "admin:") {
		t.Fatal("admin actor leaked")
	}
}
