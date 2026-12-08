//go:build integration

package httpapi

import (
	"context"
	"encoding/pem"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// This fixture exposes real TLS/auth/HTTP/UI with explicitly synthetic machine
// observations. It runs no node, reconciler or VM, and cannot prove runtime wake.
func TestIdleBrowserFixture(t *testing.T) {
	dir := os.Getenv("AGENTS_CLOUD_IDLE_BROWSER_DIR")
	if dir == "" {
		t.Skip("opt-in private browser directory required")
	}
	if !filepath.IsAbs(dir) || recoveryBrowserPrivate(dir, true) != nil {
		t.Fatal("unsafe browser directory")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("empty private directory required")
	}
	cfg, e := pgx.ParseConfig(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL"))
	if e != nil || !accountRecoveryBrowserDatabaseAllowed(cfg) {
		t.Fatal("isolated loopback agents_cloud_test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var schema string
	result := map[string]any{"completed": false, "scope": "CP-only synthetic machine observations; no runtime wake proof"}
	// Register before nested fixture cleanup so final evidence follows schema drop.
	t.Cleanup(func() {
		removed := true
		for _, name := range []string{"handoff.json", "complete.json", "ca.pem"} {
			if e := os.Remove(filepath.Join(dir, name)); e != nil && !os.IsNotExist(e) {
				removed = false
			}
		}
		admin := stdlib.OpenDB(*cfg)
		defer admin.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		var exists bool
		err := admin.QueryRowContext(clean, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&exists)
		result["credential_cleanup_completed"] = removed
		result["schema_cleanup_completed"] = err == nil && !exists
		if !removed || err != nil || exists {
			t.Error("fixture cleanup failed")
		}
		if t.Failed() {
			result["completed"] = false
		}
		if recoveryBrowserWrite(filepath.Join(dir, "fixture-result.json"), result) != nil {
			t.Error("result write failed")
		}
	})
	f, running, broker := terminalRunningFixture(t)
	if e = f.db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); e != nil {
		t.Fatal("schema lookup failed")
	}
	f.server.Close()
	principal, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal("fixture identity unavailable")
	}
	password, e := auth.GenerateToken()
	if e != nil {
		t.Fatal("password generation failed")
	}
	if _, e = f.service.ChangePassword(ctx, f.token, "long HTTP events password", password); e != nil {
		t.Fatal("fixture password rotation failed")
	}
	login, e := f.service.Login(ctx, principal.User.Email, password)
	if e != nil {
		t.Fatal("fixture login failed")
	}
	principal, e = f.service.Authenticate(ctx, login.SessionToken)
	if e != nil {
		t.Fatal("fixture principal failed")
	}
	store := f.handler.machines
	if e = store.ConfigureCapacity(ctx, principal.User.ID, "node-a", machines.Capacity{VCPUs: 8, MemoryMiB: 8192, DiskMiB: 8192}); e != nil {
		t.Fatal("fixture capacity failed")
	}
	var template string
	if e = f.db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, running).Scan(&template); e != nil {
		t.Fatal("template lookup failed")
	}
	ids := map[string]string{"running": running}
	for _, reason := range []string{"user", "max_runtime"} {
		m, _, err := store.Create(ctx, principal.User.ID, f.project, "idle-browser-"+reason, template)
		if err != nil {
			t.Fatal("synthetic machine creation failed")
		}
		if _, err = store.SetIdlePolicy(ctx, principal, f.project, m.ID, machines.IdlePolicy{Version: 1, IdleSeconds: 60}); err != nil {
			t.Fatal("policy seed failed")
		}
		if _, err = f.db.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',observed_state='suspended' WHERE id=$1`, m.ID); err != nil {
			t.Fatal("synthetic state seed failed")
		}
		if _, err = f.db.ExecContext(ctx, `UPDATE machine_idle_policies SET suspension_reason=$2 WHERE machine_id=$1`, m.ID, reason); err != nil {
			t.Fatal("reason seed failed")
		}
		ids[reason] = m.ID
	}
	if e = f.service.Logout(ctx, login.SessionToken); e != nil {
		t.Fatal("seed session logout failed")
	}
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	origin := "https://" + server.Listener.Addr().String()
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal("issuer generation failed")
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal("issuer load failed")
	}
	c := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused-fixture-db", TLSCertFile: "/unused-fixture-cert", TLSKeyFile: "/unused-fixture-key"}
	handler, e := NewWithMachines(f.service, c, enrollment.NewStore(f.db, issuer), store)
	if e != nil {
		t.Fatal("TLS handler failed")
	}
	h := handler.(*Handler)
	h.terminalBroker = broker
	h.terminalContext = ctx
	h.terminalSlots = streamlimit.New(terminalStreamCapacity, streamlimit.DefaultShares())
	server.Config.Handler = h
	server.StartTLS()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	file, e := os.OpenFile(filepath.Join(dir, "ca.pem"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("CA file failed")
	}
	_, e = file.Write(cert)
	if e == nil {
		e = file.Sync()
	}
	ce := file.Close()
	if e != nil || ce != nil {
		t.Fatal("CA write failed")
	}
	nonce, e := auth.GenerateToken()
	if e != nil {
		t.Fatal("nonce generation failed")
	}
	checks := []string{"policy_saved", "lease_acquired_renewed_released", "readable_deadlines", "user_resume_required", "max_resume_required", "desktop", "mobile", "session_teardown", "console_clean"}
	if recoveryBrowserWrite(filepath.Join(dir, "handoff.json"), map[string]any{"origin": origin, "email": principal.User.Email, "password": password, "project_id": f.project, "machines": ids, "nonce": nonce, "required_checks": checks, "completion_file": filepath.Join(dir, "complete.json"), "ca_file": filepath.Join(dir, "ca.pem"), "expected_policy": machines.IdlePolicy{Version: 1, IdleSeconds: 60, MaxRuntimeSeconds: 120}, "scope": result["scope"]}) != nil {
		t.Fatal("handoff failed")
	}
	var receipt struct {
		Nonce  string          `json:"nonce"`
		Checks map[string]bool `json:"checks"`
	}
	for {
		ok, err := recoveryBrowserRead(filepath.Join(dir, "complete.json"), &receipt)
		if err != nil {
			t.Fatal("receipt rejected")
		}
		if ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("browser deadline expired")
		case <-time.After(250 * time.Millisecond):
		}
	}
	if receipt.Nonce != nonce || len(receipt.Checks) != len(checks) {
		t.Fatal("receipt binding mismatch")
	}
	for _, check := range checks {
		if !receipt.Checks[check] {
			t.Fatal("browser check missing")
		}
	}
	var idle, maximum, leases, live int
	if e = f.db.QueryRowContext(ctx, `SELECT idle_seconds,max_runtime_seconds FROM machine_idle_policies WHERE machine_id=$1`, running).Scan(&idle, &maximum); e != nil || idle != 60 || maximum != 120 {
		t.Fatal("policy state mismatch")
	}
	if e = f.db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE released_at IS NULL) FROM machine_keepalive_leases WHERE machine_id=$1`, running).Scan(&leases, &live); e != nil || leases < 1 || live != 0 {
		t.Fatal("lease release state mismatch")
	}
	var terminals int
	if e = f.db.QueryRowContext(ctx, `SELECT count(*) FROM terminal_sessions WHERE machine_id IN ($1,$2)`, ids["user"], ids["max_runtime"]).Scan(&terminals); e != nil || terminals != 0 {
		t.Fatal("refused access created terminal")
	}
	var sessions int
	if e = f.db.QueryRowContext(ctx, `SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()`, principal.User.ID).Scan(&sessions); e != nil || sessions != 0 {
		t.Fatal("browser session logout not confirmed")
	}
	result["sessions_revoked"] = true
	result["completed"] = true
	result["checks"] = receipt.Checks
	result["policy_verified"] = true
	result["leases_released"] = leases
	result["refused_terminals_absent"] = true
}
