//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/migrations"
	"net/url"
	"os"
	"path/filepath"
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
	for i := 0; i < 2; i++ {
		if e = localOIDCCommand(args, &out, executeLocalOIDC); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = s.Authenticate(ctx, oidc.SessionToken); !errors.Is(e, auth.ErrUnauthorized) {
		t.Fatal("unbound session survived", e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_changes`).Scan(&count); e != nil || count != 2 {
		t.Fatal("nonidempotent mapping audit", count, e)
	}
}
