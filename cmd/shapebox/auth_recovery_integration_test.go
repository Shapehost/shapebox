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
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

func guardedRecoveryTestDSN(raw string) bool {
	c, err := pgx.ParseConfig(raw)
	if err != nil || c.Database != "agents_cloud_test" {
		return false
	}
	loopback := func(host string) bool { ip := net.ParseIP(host); return ip != nil && ip.IsLoopback() }
	if !loopback(c.Host) {
		return false
	}
	for _, fallback := range c.Fallbacks {
		if !loopback(fallback.Host) {
			return false
		}
	}
	return true
}

func TestLocalRecoveryDatabaseGuardRejectsOverrides(t *testing.T) {
	for _, raw := range []string{
		"postgres://127.0.0.1/agents_cloud_test?host=remote.example",
		"postgres://127.0.0.1/agents_cloud_test?dbname=production",
		"postgres://127.0.0.1/agents_cloud_test?host=127.0.0.1,remote.example",
	} {
		if guardedRecoveryTestDSN(raw) {
			t.Fatal("unsafe effective database admitted")
		}
	}
	if !guardedRecoveryTestDSN("postgres://127.0.0.1/agents_cloud_test?sslmode=disable") {
		t.Fatal("loopback fixture denied")
	}
}

func TestLocalRecoveryCommandPostgreSQL(t *testing.T) {
	raw := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("requires disposable loopback PostgreSQL")
	}
	if !guardedRecoveryTestDSN(raw) {
		t.Fatal("requires effective loopback agents_cloud_test database")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Path != "/agents_cloud_test" {
		t.Fatal("requires agents_cloud_test PostgreSQL URL")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		t.Fatal("requires literal loopback PostgreSQL")
	}
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "recover", true: "missing_ledger"}[missing], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			admin, err := sql.Open("pgx", raw)
			if err != nil {
				t.Fatal("open fixture database")
			}
			defer admin.Close()
			var random [16]byte
			if _, err = rand.Read(random[:]); err != nil {
				t.Fatal(err)
			}
			schema := "cli_recovery_" + hex.EncodeToString(random[:])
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
			owned := *u
			q := owned.Query()
			q.Set("search_path", schema)
			owned.RawQuery = q.Encode()
			db, err := sql.Open("pgx", owned.String())
			if err != nil {
				t.Fatal("open owned fixture")
			}
			defer db.Close()
			service := auth.NewService(db)
			const email = "cli-recovery@example.test"
			const oldPassword = "old protected integration password"
			const newPassword = "new protected integration password"
			var login auth.LoginResult
			if !missing {
				if err = migrations.Apply(ctx, db); err != nil {
					t.Fatal(err)
				}
				token, e := auth.GenerateToken()
				if e != nil {
					t.Fatal(e)
				}
				if e = service.IssueBootstrap(ctx, token, time.Minute); e != nil {
					t.Fatal(e)
				}
				login, err = service.RedeemBootstrap(ctx, token, email, oldPassword, "CLI recovery test")
				if err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			dsnPath := filepath.Join(dir, "database.url")
			configPath := filepath.Join(dir, "control-plane.json")
			if err = os.WriteFile(dsnPath, []byte(owned.String()), 0600); err != nil {
				t.Fatal("write protected DSN")
			}
			cfg := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: dsnPath, DevLoopback: true}
			cfgRaw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(configPath, cfgRaw, 0600); err != nil {
				t.Fatal("write protected configuration")
			}
			var output bytes.Buffer
			err = localAuthCommandInput([]string{"recover", "--config", configPath, "--email", email, "--password-stdin"}, strings.NewReader(newPassword+"\n"), &output, executeLocalRecovery)
			if missing {
				if err == nil || output.Len() != 0 {
					t.Fatal("missing ledger accepted")
				}
				var count int
				if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1`, schema).Scan(&count); e != nil || count != 0 {
					t.Fatal("CLI created schema objects")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var receipt struct {
				Change         auth.PasswordChangeResult `json:"password_change"`
				SignInRequired bool                      `json:"sign_in_required"`
			}
			decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
			decoder.DisallowUnknownFields()
			if err = decoder.Decode(&receipt); err != nil {
				t.Fatal("invalid receipt")
			}
			if !receipt.SignInRequired || receipt.Change.Method != "local_administrator" || receipt.Change.UserID != login.User.ID || receipt.Change.ID == "" || receipt.Change.CreatedAt.IsZero() {
				t.Fatal("receipt binding failed")
			}
			for _, secret := range []string{oldPassword, newPassword, login.SessionToken, owned.String(), "password_hash", "session_token"} {
				if strings.Contains(output.String(), secret) {
					t.Fatal("receipt exposed secret")
				}
			}
			if _, err = service.Authenticate(ctx, login.SessionToken); !errors.Is(err, auth.ErrUnauthorized) {
				t.Fatal("old session survived")
			}
			if _, err = service.Login(ctx, email, oldPassword); !errors.Is(err, auth.ErrUnauthorized) {
				t.Fatal("old password survived")
			}
			if _, err = service.Login(ctx, email, newPassword); err != nil {
				t.Fatal("new login failed")
			}
			var count int
			if err = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_password_changes WHERE id=$1 AND user_id=$2 AND method='local_administrator'`, receipt.Change.ID, login.User.ID).Scan(&count); err != nil || count != 1 {
				t.Fatal("audit receipt mismatch")
			}
		})
	}
}
