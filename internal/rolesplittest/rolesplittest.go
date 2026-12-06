// Package rolesplittest builds the PostgreSQL fixture of the SEC-07
// database role split for integration tests: an owner (migration) role
// that owns a fresh schema, and a separate runtime role, both logging in
// with their own passwords. It needs AGENTS_CLOUD_TEST_DATABASE_URL to name
// a disposable server as a superuser, and skips otherwise. It does not
// migrate: callers run migrations.ApplyForRuntime on Owner.
package rolesplittest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Statements the documentation gives an administrator (docs/operator/audit.md).
const (
	OwnerAttributes   = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
	RuntimeAttributes = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
)

// Fixture is one split installation in its own schema.
type Fixture struct {
	// Admin is the superuser pool of the test database (no search_path).
	Admin *sql.DB
	// Owner and Runtime select Schema and log in as OwnerRole and
	// RuntimeRole.
	Owner, Runtime         *sql.DB
	OwnerRole, RuntimeRole string
	Schema                 string
	// OwnerURL and RuntimeURL are postgres:// URLs of the two logins with
	// search_path set to Schema.
	OwnerURL, RuntimeURL string
}

func random(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b[:])
}

// New creates the roles and the schema, and drops all three at cleanup.
func New(t testing.TB) Fixture {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin := stdlib.OpenDB(*cfg.Copy())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var super bool
	if err = admin.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&super); err != nil || !super {
		admin.Close()
		t.Skip("the role-split fixture creates roles and needs a superuser")
	}
	f := Fixture{Admin: admin, OwnerRole: random("ac_owner_"), RuntimeRole: random("ac_runtime_"), Schema: random("role_split_")}
	ownerPassword, runtimePassword := random("pw"), random("pw")
	exec := func(q string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	exec("CREATE ROLE " + f.OwnerRole + " " + OwnerAttributes + " PASSWORD '" + ownerPassword + "'")
	exec("CREATE ROLE " + f.RuntimeRole + " " + RuntimeAttributes + " PASSWORD '" + runtimePassword + "'")
	exec("CREATE SCHEMA " + f.Schema + " AUTHORIZATION " + f.OwnerRole)
	open := func(role, password string) (*sql.DB, string) {
		c := cfg.Copy()
		c.User, c.Password = role, password
		c.RuntimeParams["search_path"] = f.Schema
		c.RuntimeParams["application_name"] = f.Schema
		db := stdlib.OpenDB(*c)
		db.SetMaxOpenConns(32)
		u, err := url.Parse(dsn)
		if err != nil || u.Scheme == "" {
			return db, ""
		}
		u.User = url.UserPassword(role, password)
		q := u.Query()
		q.Set("search_path", f.Schema)
		u.RawQuery = q.Encode()
		return db, u.String()
	}
	f.Owner, f.OwnerURL = open(f.OwnerRole, ownerPassword)
	f.Runtime, f.RuntimeURL = open(f.RuntimeRole, runtimePassword)
	t.Cleanup(func() {
		f.Owner.Close()
		f.Runtime.Close()
		clean, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		admin.ExecContext(clean, `SELECT pg_terminate_backend(pid,1000) FROM pg_stat_activity WHERE application_name=$1 AND pid<>pg_backend_pid()`, f.Schema)
		for _, q := range []string{"DROP SCHEMA IF EXISTS " + f.Schema + " CASCADE", "DROP OWNED BY " + f.RuntimeRole, "DROP OWNED BY " + f.OwnerRole, "DROP ROLE IF EXISTS " + f.RuntimeRole, "DROP ROLE IF EXISTS " + f.OwnerRole} {
			if _, err := admin.ExecContext(clean, q); err != nil {
				t.Error(q, err)
			}
		}
		admin.Close()
	})
	return f
}
