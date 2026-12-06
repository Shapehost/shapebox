//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/migrations"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOIDCMappingCLIActualPostgreSQL(t *testing.T) {
	raw := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("requires disposable loopback PostgreSQL")
	}
	if !guardedRecoveryTestDSN(raw) {
		t.Fatal("requires effective loopback agents_cloud_test")
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" {
		t.Fatal("URL required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, e := sql.Open("pgx", raw)
	if e != nil {
		t.Fatal("open fixture")
	}
	defer admin.Close()
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		t.Fatal(e)
	}
	schema := "oidc_cli_" + hex.EncodeToString(id[:])
	if _, e = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal("create fixture schema")
	}
	defer func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := admin.ExecContext(c, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error("cleanup owned schema")
		}
	}()
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, e := sql.Open("pgx", u.String())
	if e != nil {
		t.Fatal("open schema")
	}
	defer db.Close()
	if e = migrations.Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	s := auth.NewService(db)
	token, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	login, e := s.RedeemBootstrap(ctx, token, "oidc-cli@example.test", "existing local password", "OIDC CLI")
	if e != nil {
		t.Fatal(e)
	}
	dsn := filepath.Join(t.TempDir(), "database-url")
	if e = os.WriteFile(dsn, []byte(u.String()), 0600); e != nil {
		t.Fatal("write DSN")
	}
	cfg := oidcCLIConfig(t, dsn)
	args := []string{"bind", "--config", cfg, "--issuer", "https://id.example", "--subject", "cli-subject", "--email", login.User.Email}
	var out bytes.Buffer
	for i := 0; i < 2; i++ {
		if e = localOIDCCommand(args, &out, executeLocalOIDC); e != nil {
			t.Fatal(e)
		}
	}
	oidc, e := s.LoginOIDC(ctx, "https://id.example", "cli-subject")
	if e != nil || oidc.User.ID != login.User.ID {
		t.Fatal("binding login", e)
	}
	args = args[:7]
	args[0] = "unbind"
	// SEC-07: the unbind records its audit event under the configured head
	// lock timeout. With the chain head held, the command fails, says an
	// exact retry is safe, and commits nothing: the mapping and the sessions
	// stay. The retries then unbind once and record one event pair.
	var c map[string]any
	if raw, e := os.ReadFile(cfg); e != nil || json.Unmarshal(raw, &c) != nil {
		t.Fatal("read config", e)
	}
	c["audit_head_lock_timeout_ms"] = 200
	updated, _ := json.Marshal(c)
	if e = os.WriteFile(cfg, updated, 0600); e != nil {
		t.Fatal(e)
	}
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	started := time.Now()
	e = localOIDCCommand(args, &out, executeLocalOIDC)
	waited := time.Since(started)
	_ = holder.Rollback()
	audit.Configure(audit.Recorder{})
	if e == nil || e.Error() != "OIDC mapping failed or outcome unknown; exact retries are safe" {
		t.Fatal("unbind with the head held", e)
	}
	// The configured timeout, not the command's 30 s deadline, ended it, and
	// it is read as milliseconds: the command waited about the 200 ms set.
	if waited > 10*time.Second {
		t.Fatal("unbind waited past the configured head lock timeout", waited)
	}
	if waited < 150*time.Millisecond {
		t.Fatal("unbind gave up before the configured head lock timeout", waited)
	}
	if _, e = s.Authenticate(ctx, oidc.SessionToken); e != nil {
		t.Fatal("the failed unbind revoked the session", e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_identities`).Scan(&count); e != nil || count != 1 {
		t.Fatal("the failed unbind removed the mapping", count, e)
	}
	for i := 0; i < 2; i++ {
		if e = localOIDCCommand(args, &out, executeLocalOIDC); e != nil {
			t.Fatal(e)
		}
	}
	audit.Configure(audit.Recorder{})
	if _, e = s.Authenticate(ctx, oidc.SessionToken); !errors.Is(e, auth.ErrUnauthorized) {
		t.Fatal("unbound session survived", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_changes`).Scan(&count); e != nil || count != 2 {
		t.Fatal("nonidempotent mapping audit", count, e)
	}
	var change string
	if e = db.QueryRowContext(ctx, `SELECT id FROM auth_oidc_changes WHERE action='unbind'`).Scan(&change); e != nil {
		t.Fatal(e)
	}
	rows, e := db.QueryContext(ctx, `SELECT action||' '||actor_kind||' '||actor_id||' '||authn_method||' '||target_id||' '||details::text FROM audit_events WHERE action IN ('auth.oidc.unbind','auth.session.revoke_all') ORDER BY seq`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var r string
		if e = rows.Scan(&r); e != nil {
			t.Fatal(e)
		}
		got = append(got, r)
	}
	user := login.User.ID
	want := []string{"auth.oidc.unbind operator_cli local local_cli " + user + ` {"change_id": "` + change + `"}`, "auth.session.revoke_all operator_cli local local_cli " + user + ` {"sessions_revoked": 2}`}
	if rows.Err() != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unbind events %q, want %q", got, want)
	}
	if receipt, e := audit.VerifyDatabase(ctx, db, 1, true); e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatal(receipt, e)
	}
}
