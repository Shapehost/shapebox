//go:build integration

package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/migrations"
)

// The combined runner launches a dedicated Go process per fixture.
// Keep its cleanup callbacks alive when the driver exits without a receipt.
// An ordinary integration test process must retain its usual signal handlers.
func browserFixtureContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if os.Getenv("SHAPEBOX_BROWSER_RUNNER") != "1" {
		return ctx, cancel
	}
	controlled, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	return controlled, func() {
		stop()
		cancel()
	}
}

func recoveryBrowserPrivate(path string, dir bool) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	mode := os.FileMode(0600)
	if dir {
		mode = 0700
	}
	if !ok || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != mode || st.Mode()&os.ModeSymlink != 0 || dir != st.IsDir() || !dir && !st.Mode().IsRegular() {
		return fmt.Errorf("unsafe fixture file")
	}
	return nil
}
func recoveryBrowserWrite(path string, v any) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".recovery-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}
func recoveryBrowserRead(path string, v any) (bool, error) {
	if e := recoveryBrowserPrivate(path, false); os.IsNotExist(e) {
		return false, nil
	} else if e != nil {
		return false, e
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return false, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return false, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return false, fmt.Errorf("unsafe fixture input")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil {
		return false, e
	}
	if len(raw) > 4096 {
		return false, fmt.Errorf("fixture input too large")
	}
	if e = json.Unmarshal(raw, v); e != nil {
		return false, fmt.Errorf("invalid fixture input")
	}
	return true, nil
}

// These private ephemeral files satisfy the normal configuration contract. The
// fixture never constructs enrollment or execution-grant services from them.
func recoveryBrowserConfig(t *testing.T, listen, origin string) config.Config {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture issuer generation failed")
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal("fixture issuer certificate failed")
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("fixture issuer encoding failed")
	}
	signing, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal("fixture signing key generation failed")
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal("fixture configuration write failed")
		}
		return path
	}
	ca := write("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	caKey := write("issuer-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	return config.Config{Listen: listen, ExternalOrigin: origin, DatabaseURLFile: filepath.Join(dir, "unused-database-url"), TLSCertFile: ca, TLSKeyFile: caKey, NodeCACertFile: ca, NodeCAKeyFile: caKey, ExecutionSigningKeyFile: write("execution-key.pem", signing), PublicationBackendID: "seeded-local", PublicationBackendSHA256: strings.Repeat("a", 64), PublicationBackendScope: "local"}
}

func TestSnapshotRecoveryBrowserConfiguration(t *testing.T) {
	cfg := recoveryBrowserConfig(t, "127.0.0.1:12345", "https://127.0.0.1:12345")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithMachines(auth.NewService(nil), cfg, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// Opt-in, CP-only fixture. No runtime process, object backend or production
// fixture route is started. All observations are explicitly seeded CP data.
func TestSnapshotRecoveryBrowserFixture(t *testing.T) {
	work := os.Getenv("SHAPEBOX_RECOVERY_BROWSER_DIR")
	if work == "" {
		t.Skip("opt-in private browser fixture directory required")
	}
	if !filepath.IsAbs(work) || filepath.Clean(work) != work || recoveryBrowserPrivate(work, true) != nil {
		t.Fatal("invalid private fixture directory")
	}
	for _, name := range []string{"handoff.json", "control.json", "control-result.json", "completion.json", "fixture-result.json", "ca.pem"} {
		if _, e := os.Lstat(filepath.Join(work, name)); !os.IsNotExist(e) {
			t.Fatal("fixture directory contains prior artifacts")
		}
	}
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("isolated test database required")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := browserFixtureContext(15 * time.Minute)
	defer cancel()
	adminDB := stdlib.OpenDB(*cfg)
	defer adminDB.Close()
	nonce := make([]byte, 12)
	if _, e = rand.Read(nonce); e != nil {
		t.Fatal("fixture identity failed")
	}
	schema := "recovery_browser_" + hex.EncodeToString(nonce)
	if _, e = adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal("fixture schema creation failed")
	}
	// The fixture pool gets its own copy: stdlib.OpenDB copies ConnConfig
	// shallowly, so the admin pool would otherwise share RuntimeParams.
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	completed := false
	defer func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		_, err := adminDB.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE")
		credentialsClean := true
		for _, name := range []string{"handoff.json", "control.json", "control-result.json", "completion.json", "ca.pem"} {
			if removeErr := os.Remove(filepath.Join(work, name)); removeErr != nil && !os.IsNotExist(removeErr) {
				credentialsClean = false
			}
		}
		if resultErr := recoveryBrowserWrite(filepath.Join(work, "fixture-result.json"), map[string]any{"completed": completed, "schema_cleanup_completed": err == nil, "credential_cleanup_completed": credentialsClean, "seeded_control_plane_only": true, "runtime_exercised": false, "off_host_durable": false}); resultErr != nil {
			t.Error("fixture result write failed")
		}
		if !credentialsClean {
			t.Error("private fixture file cleanup failed")
		}
		if err != nil {
			t.Error("owned schema cleanup failed")
		}
	}()
	requireAdminUntagged(t, ctx, adminDB, schema)
	if e = migrations.Apply(ctx, db); e != nil {
		t.Fatal("fixture migrations failed")
	}
	svc := auth.NewService(db)
	bootstrap, e := auth.GenerateToken()
	if e != nil {
		t.Fatal("bootstrap generation failed")
	}
	if e = svc.IssueBootstrap(ctx, bootstrap, time.Minute); e != nil {
		t.Fatal("bootstrap issuance failed")
	}
	password, e := auth.GenerateToken()
	if e != nil {
		t.Fatal("password generation failed")
	}
	login, e := svc.RedeemBootstrap(ctx, bootstrap, "recovery-browser@example.test", password, "Seeded recovery lab")
	if e != nil {
		t.Fatal("fixture bootstrap failed")
	}
	projects, e := svc.Projects(ctx, login.SessionToken)
	if e != nil || len(projects) != 1 {
		t.Fatal("fixture project missing")
	}
	project := projects[0].ID
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal("fixture seed/control statement failed")
		}
	}
	for _, u := range []string{"viewer", "foreign"} {
		exec(`INSERT INTO auth_users(id,email,password_hash) SELECT $1,$2,password_hash FROM auth_users WHERE id=$3`, "recovery-"+u, "recovery-"+u+"@example.test", login.User.ID)
	}
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'recovery-viewer','viewer')`, project)
	empty := strings.Repeat("0", 32)
	exec(`INSERT INTO projects(id,name) VALUES($1,'Empty recovery project')`, empty)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, empty, login.User.ID)
	ids := seedRecoveryBrowser(t, ctx, db, project, login.User.ID)
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	defer server.Listener.Close() // Also close setup failures before StartTLS.
	origin := "https://" + server.Listener.Addr().String()
	h, e := NewWithMachines(svc, recoveryBrowserConfig(t, server.Listener.Addr().String(), origin), nil, machines.NewStore(db))
	if e != nil {
		t.Fatal("fixture handler failed")
	}

	server.Config.Handler = h
	server.StartTLS()
	ca := filepath.Join(work, "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); e != nil {
		t.Fatal("fixture CA write failed")
	}
	handoff := map[string]any{"origin": origin, "email": "recovery-browser@example.test", "password": password, "viewer_email": "recovery-viewer@example.test", "foreign_email": "recovery-foreign@example.test", "project_id": project, "empty_project_id": empty, "fixture_ids": ids, "ca_file": ca, "control_file": filepath.Join(work, "control.json"), "control_result_file": filepath.Join(work, "control-result.json"), "completion_file": filepath.Join(work, "completion.json"), "seeded_control_plane_only": true}
	if e = recoveryBrowserWrite(filepath.Join(work, "handoff.json"), handoff); e != nil {
		t.Fatal("fixture handoff write failed")
	}
	controls := map[string]string{}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("browser fixture timed out")
		case <-tick.C:
			var completion struct {
				Completed      bool `json:"completed"`
				Desktop        bool `json:"desktop"`
				Mobile         bool `json:"mobile"`
				API            bool `json:"api"`
				CLI            bool `json:"cli"`
				StaleActions   bool `json:"stale_actions"`
				RestoreBlocked bool `json:"restore_blocked"`
				ManifestDamage bool `json:"manifest_damage"`
				RestorePaging  bool `json:"restore_paging"`
			}
			present, err := recoveryBrowserRead(filepath.Join(work, "completion.json"), &completion)
			if err != nil {
				t.Fatal("invalid completion")
			}
			if present {
				if !completion.Completed || !completion.Desktop || !completion.Mobile || !completion.API || !completion.CLI || !completion.StaleActions || !completion.RestoreBlocked || !completion.ManifestDamage || !completion.RestorePaging {
					t.Fatal("browser acceptance incomplete")
				}
				var intact bool
				err := db.QueryRowContext(ctx, `SELECT
 NOT EXISTS(SELECT FROM snapshot_restore_references WHERE snapshot_id=$1)
 AND NOT EXISTS(SELECT FROM publication_restore_references WHERE publication_id=$2)
 AND NOT EXISTS(SELECT FROM operations WHERE project_id=$3 AND action IN ('machine.restore','machine.restore.publication'))
 AND (SELECT count(*) FROM publication_restore_references r JOIN operations o ON o.id=r.operation_id
      WHERE r.project_id=$3 AND r.publication_id=$4 AND r.released_at IS NOT NULL AND o.action='fixture.history')=1025
 AND EXISTS(SELECT FROM snapshot_reservations WHERE snapshot_id=$1 AND disk_mib=256 AND released_at IS NULL)
 AND EXISTS(SELECT FROM snapshot_publication_reservations WHERE publication_id=$2 AND remote_mib=256 AND remote_released_at IS NULL)`,
					ids["ready_snapshot"], ids["released_publication"], project, ids["stale_publication"]).Scan(&intact)
				if err != nil || !intact {
					t.Fatal("browser fixture admitted a restore or changed a retained reservation")
				}
				completed = true
				return
			}
			var control struct {
				ID     string `json:"id"`
				Action string `json:"action"`
			}
			present, err = recoveryBrowserRead(filepath.Join(work, "control.json"), &control)
			if err != nil {
				t.Fatal("invalid control")
			}
			if !present {
				continue
			}
			if len(control.ID) < 8 || len(control.ID) > 32 {
				t.Fatal("invalid control identity")
			}
			if _, err = hex.DecodeString(control.ID); err != nil {
				t.Fatal("invalid control identity")
			}
			if old, ok := controls[control.ID]; ok {
				if old != control.Action {
					t.Fatal("control identity changed")
				}
				if e = recoveryBrowserWrite(filepath.Join(work, "control-result.json"), map[string]any{"id": control.ID, "completed": true}); e != nil {
					t.Fatal("control replay result failed")
				}
				continue
			}
			if len(controls) >= 8 {
				t.Fatal("control budget exceeded")
			}
			switch control.Action {
			case "hold_snapshot":
				exec(`UPDATE snapshot_transfer_references SET released_at=NULL WHERE publication_id=$1 AND project_id=$2`, ids["stale_publication"], project)
			case "verify_publication":
				exec(`UPDATE snapshot_publications SET state='verified',dispatch_started_at=clock_timestamp() WHERE id=$1 AND project_id=$2 AND state='pending'`, ids["stale_publication"], project)
				exec(`UPDATE operations SET status='succeeded',revision=2 WHERE id=(SELECT operation_id FROM snapshot_publications WHERE id=$1 AND project_id=$2)`, ids["stale_publication"], project)
			case "damage_manifests":
				// Exercise a refresh with two damaged records: one still held by
				// a transfer, the other deleted locally but published remotely.
				exec(`UPDATE disk_snapshots SET manifest='{"fixture":"damaged"}' WHERE project_id=$1 AND id IN ($2,$3)`, project, ids["stale_snapshot"], ids["deleted_snapshot"])
			case "seed_restore_history":
				seedRecoveryBrowserHistory(t, ctx, db, project, ids["stale_publication"])
			case "revoke_operator":
				exec(`DELETE FROM project_memberships WHERE user_id=$1 AND project_id=$2`, login.User.ID, project)
			default:
				t.Fatal("unsupported fixture control")
			}
			controls[control.ID] = control.Action
			if e = recoveryBrowserWrite(filepath.Join(work, "control-result.json"), map[string]any{"id": control.ID, "completed": true}); e != nil {
				t.Fatal("control result failed")
			}
		}
	}
}

func TestSnapshotRecoveryBrowserPrivateHandoff(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "handoff.json")
	if e := recoveryBrowserWrite(path, map[string]string{"fixture": "private"}); e != nil {
		t.Fatal(e)
	}
	var got map[string]string
	if ok, e := recoveryBrowserRead(path, &got); e != nil || !ok || got["fixture"] != "private" {
		t.Fatal(ok, e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := recoveryBrowserRead(path, &got); e == nil {
		t.Fatal("public handoff accepted")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link.json")
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e := recoveryBrowserRead(link, &got); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.WriteFile(path, []byte(strings.Repeat(" ", 4097)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := recoveryBrowserRead(path, &got); e == nil {
		t.Fatal("oversized input accepted")
	}
}

// Seed released imports only after the driver checks the original small view.
// A distinct fixture action preserves the final assertion that no actual
// restore was admitted. All references share a timestamp to exercise ties.
func seedRecoveryBrowserHistory(t *testing.T, ctx context.Context, db *sql.DB, project, publication string) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("begin history seed")
	}
	defer tx.Rollback()
	insert := func(query string, args ...any) {
		t.Helper()
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			t.Fatal("insert browser restore history", err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1025 {
			t.Fatal("incomplete browser restore history", n, err)
		}
	}
	insert(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status)
 SELECT repeat('a',28)||lpad(n::text,4,'0'),$1,'fixture.history','history-'||n,decode(repeat('a',64),'hex'),'{}','succeeded'
 FROM generate_series(1,1025) n`, project)
	insert(`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id)
 SELECT repeat('9',28)||right(o.id,4),o.project_id,m.template_id,o.id,repeat('b',28)||right(o.id,4),m.node_id,m.node_generation_sha256,1,1,'deleted','deleted',o.id
 FROM operations o JOIN snapshot_publications p ON p.project_id=o.project_id
 JOIN disk_snapshots d ON d.id=p.snapshot_id JOIN machines m ON m.id=d.source_machine_id
 WHERE o.project_id=$1 AND o.action='fixture.history' AND p.id=$2`, project, publication)
	insert(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 SELECT o.id,m.id,m.node_id,m.assignment_id,1,1,m.node_generation_sha256
 FROM operations o JOIN machines m ON m.operation_id=o.id
 WHERE o.project_id=$1 AND o.action='fixture.history'`, project)
	insert(`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib,created_at,released_at)
 SELECT o.id,p.id,m.id,m.node_id,o.project_id,p.issuer_user_id,40,transaction_timestamp(),transaction_timestamp()
 FROM operations o JOIN machines m ON m.operation_id=o.id JOIN snapshot_publications p ON p.project_id=o.project_id
 WHERE o.project_id=$1 AND o.action='fixture.history' AND p.id=$2`, project, publication)
	if err := tx.Commit(); err != nil {
		t.Fatal("commit browser restore history")
	}
}

func TestSnapshotRecoveryBrowserHistory(t *testing.T) {
	db, ctx := httpDatabase(t)
	const actor, project = "operator", "project"
	for _, query := range []string{
		`INSERT INTO auth_users(id,email,password_hash) VALUES('operator','operator@example.test','unused')`,
		`INSERT INTO projects(id,name) VALUES('project','History')`,
		`INSERT INTO project_memberships(project_id,user_id,role) VALUES('project','operator','owner')`,
	} {
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	ids := seedRecoveryBrowser(t, ctx, db, project, actor)
	seedRecoveryBrowserHistory(t, ctx, db, project, ids["stale_publication"])
	store := machines.NewStore(db)
	backend := machines.PublicationBackend{ID: "seeded-local", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	latest, err := store.SnapshotRecoveryPage(ctx, actor, project, backend, "")
	if err != nil || len(latest.Restores) != 1024 || latest.NextRestoreBefore != strings.Repeat("a", 28)+"0002" {
		t.Fatal("unexpected browser history window", err)
	}
	older, err := store.SnapshotRecoveryPage(ctx, actor, project, backend, latest.NextRestoreBefore)
	if err != nil || len(older.Restores) != 1 || older.NextRestoreBefore != "" {
		t.Fatal("unexpected browser history continuation", err)
	}
	for i, item := range append(older.Restores, latest.Restores...) {
		suffix := fmt.Sprintf("%04d", i+1)
		if item.OperationID != strings.Repeat("a", 28)+suffix || item.MachineID != strings.Repeat("9", 28)+suffix ||
			item.PublicationID != ids["stale_publication"] || item.State != "reference_released" || item.ReferenceHeld ||
			item.StagingReservedMiB != 0 || item.Actions["abort"].Eligible {
			t.Fatal("invalid released import", i+1)
		}
	}
}
