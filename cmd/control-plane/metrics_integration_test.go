//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/migrations"
)

func metricsDatabase(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	adminDB := stdlib.OpenDB(*cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	var random [12]byte
	rand.Read(random[:])
	schema := "cp_metrics_test_" + hex.EncodeToString(random[:])
	if _, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	// The fixture pool gets its own copy: stdlib.OpenDB copies ConnConfig
	// shallowly, so the admin pool would otherwise share RuntimeParams.
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	t.Cleanup(func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := adminDB.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error(e)
		}
		adminDB.Close()
		cancel()
	})
	requireAdminUntagged(t, ctx, adminDB, schema)
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}

func TestControlPlaneCollectorsAgainstPostgreSQL(t *testing.T) {
	db, ctx := metricsDatabase(t)
	const secret = "SENTINEL-TENANT-SECRET-91c2"
	for _, q := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES
 ('node-secret-a','lab','1',decode(repeat('aa',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour'),
 ('node-secret-b','lab','2',decode(repeat('bb',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour'),
 ('node-secret-c','lab','3',decode(repeat('cc',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
		`UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-secret-c'`,
		`INSERT INTO node_capacities(node_id,vcpus,memory_mib,disk_mib,maintenance) VALUES('node-secret-a',16,65536,409600,false),('node-secret-b',8,32768,204800,true),('node-secret-c',99,99,99,false)`,
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES
 (repeat('1',32),'tenant-` + secret + `','machine.create','k1',decode(repeat('a',64),'hex'),'{"token":"` + secret + `"}','pending'),
 (repeat('2',32),'tenant-` + secret + `','machine.create','k2',decode(repeat('a',64),'hex'),'{}','failed'),
 (repeat('3',32),'tenant-` + secret + `','custom.` + secret + `','k3',decode(repeat('a',64),'hex'),'{}','running')`,
		`INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES(repeat('9',32),repeat('1',32),'operation.requested','{"secret":"` + secret + `"}')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	store := machines.NewStore(db)
	m.refreshOnce(ctx, store)

	// Serve through the real bounded server on an ephemeral loopback port.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := metrics.NewServer(m.registry)
	go server.Serve(listener)
	defer server.Close()
	get := func() string {
		resp, err := http.Get("http://" + listener.Addr().String() + "/metrics")
		if err != nil {
			t.Error(err)
			return ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != metrics.ContentType {
			t.Errorf("scrape status %d type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		return string(body)
	}
	out := get()
	for _, want := range []string{
		`agents_cloud_operations{type="machine.create",status="pending"} 1`,
		`agents_cloud_operations{type="machine.create",status="failed"} 1`,
		`agents_cloud_operations{type="other",status="running"} 1`,
		`agents_cloud_nodes{state="Validating"} 2`,
		`agents_cloud_nodes{state="Revoked"} 1`,
		`agents_cloud_nodes{state="Ready"} 0`,
		`agents_cloud_nodes_maintenance 1`,
		`agents_cloud_capacity_allocatable{resource="vcpu"} 16`,
		`agents_cloud_capacity_allocatable{resource="memory_mib"} 65536`,
		`agents_cloud_capacity_allocatable{resource="disk_mib"} 409600`,
		`agents_cloud_capacity_reserved{resource="vcpu"} 0`,
		`agents_cloud_outbox_pending_events 1`,
		`agents_cloud_background_loop_failures_total{loop="metrics_snapshot"} 0`,
		`agents_cloud_storage_holds{kind="machine"} 0`,
		`agents_cloud_storage_holds{kind="checkpoint"} 0`,
		`agents_cloud_storage_holds_disk_mib{kind="snapshot"} 0`,
		`agents_cloud_machines{state="running"} 0`,
		`agents_cloud_checkpoints{state="suspended"} 0`,
		`agents_cloud_snapshots{state="ready"} 0`,
		`agents_cloud_sessions_active{kind="desktop"} 0`,
		`agents_cloud_go_goroutines `,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	// OPS-12 O1: both retention tables are sized from the catalog; neither
	// has been analyzed, so there is no row estimate yet (not a 0).
	for _, table := range machines.RetentionTables {
		if !strings.Contains(out, `agents_cloud_database_table_bytes{table="`+table+`"} `) {
			t.Fatalf("no size for %s:\n%s", table, out)
		}
	}
	if strings.Contains(out, `agents_cloud_database_table_rows_estimated{`) || strings.Contains(out, `table="other"`) || !strings.Contains(out, "agents_cloud_outbox_alert_table_bytes NaN\n") {
		t.Fatalf("retention gauges before ANALYZE:\n%s", out)
	}
	// The first refresh only initialises the transition cursor; a settled
	// transition recorded after it becomes a step observation.
	if _, err := db.ExecContext(ctx, `UPDATE operations SET created_at=clock_timestamp()-interval '90 seconds' WHERE id=repeat('2',32)`); err != nil {
		t.Fatal(err)
	}
	m.stepMu.Lock()
	m.stepCursor.At = m.stepCursor.At.Add(-time.Minute)
	m.stepMu.Unlock()
	if _, err := db.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,created_at) SELECT id,'it:failed',decode(repeat('e',64),'hex'),revision,revision+1,'failed',clock_timestamp()-interval '30 seconds' FROM operations WHERE id=repeat('2',32)`); err != nil {
		t.Fatal(err)
	}
	m.refreshOnce(ctx, store)
	if out = get(); !strings.Contains(out, `agents_cloud_operation_step_duration_seconds_count{op_class="create",step="direct",outcome="failed"} 1`) || !strings.Contains(out, `agents_cloud_operation_step_duration_seconds_bucket{op_class="create",step="total",outcome="failed",le="60"} 0`) || !strings.Contains(out, `agents_cloud_operation_step_duration_seconds_bucket{op_class="create",step="total",outcome="failed",le="120"} 1`) {
		t.Fatalf("step histogram missing:\n%s", out)
	}
	for _, leaked := range []string{secret, "node-secret", "tenant-", "postgres"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("metrics leaked %q", leaked)
		}
	}

	// Concurrent refreshes, scrapes and instrumented requests stay race-free.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				m.refreshOnce(ctx, store)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				get()
			}
		}()
	}
	wg.Wait()

	// An unreachable database counts as a failure without leaking credentials.
	db2, _ := sql.Open("pgx", "postgres://invalid:"+secret+"@127.0.0.1:1/none?connect_timeout=1")
	defer db2.Close()
	m.refreshOnce(ctx, machines.NewStore(db2))
	out = get()
	if !strings.Contains(out, `agents_cloud_background_loop_failures_total{loop="metrics_snapshot"} 1`) || strings.Contains(out, secret) {
		t.Fatalf("database failure not counted safely:\n%s", out)
	}
	m.refreshOnce(ctx, store)
	if !strings.Contains(get(), `agents_cloud_nodes{state="Revoked"} 1`) {
		t.Fatal("recovery after failure lost gauges")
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
