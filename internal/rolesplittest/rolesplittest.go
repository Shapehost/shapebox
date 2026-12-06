// Package rolesplittest builds the PostgreSQL fixture of the SEC-07
// database role split for integration tests: an owner (migration) role
// that owns a fresh database and a fresh schema in it, as the operator
// set-up creates them (docs/operator/audit.md), and a separate runtime
// role, both logging in with their own passwords. Owning the database lets
// the owner revoke TEMPORARY on it from PUBLIC (SEC-91). It needs AGENTS_CLOUD_TEST_DATABASE_URL to name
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
	// Admin is a superuser pool of Database (no search_path).
	Admin *sql.DB
	// Database is the fixture's own database, owned by OwnerRole.
	Database string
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
	server := stdlib.OpenDB(*cfg.Copy())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var super bool
	if err = server.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&super); err != nil || !super {
		server.Close()
		t.Skip("the role-split fixture creates roles and needs a superuser")
	}
	f := Fixture{OwnerRole: random("ac_owner_"), RuntimeRole: random("ac_runtime_"), Schema: random("role_split_"), Database: random("ac_split_")}
	ownerPassword, runtimePassword := random("pw"), random("pw")
	exec := func(db *sql.DB, q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	exec(server, "CREATE ROLE "+f.OwnerRole+" "+OwnerAttributes+" PASSWORD '"+ownerPassword+"'")
	exec(server, "CREATE ROLE "+f.RuntimeRole+" "+RuntimeAttributes+" PASSWORD '"+runtimePassword+"'")
	exec(server, "CREATE DATABASE "+f.Database+" TEMPLATE template0 ENCODING 'UTF8' OWNER "+f.OwnerRole)
	ac := cfg.Copy()
	ac.Database = f.Database
	f.Admin = stdlib.OpenDB(*ac)
	exec(f.Admin, "CREATE SCHEMA "+f.Schema+" AUTHORIZATION "+f.OwnerRole)
	open := func(role, password string) (*sql.DB, string) {
		c := cfg.Copy()
		c.Database = f.Database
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
		u.Path, u.RawPath = "/"+f.Database, ""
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
		f.Admin.Close()
		for _, q := range []string{"DROP DATABASE IF EXISTS " + f.Database + " WITH (FORCE)", "DROP ROLE IF EXISTS " + f.RuntimeRole, "DROP ROLE IF EXISTS " + f.OwnerRole} {
			if _, err := server.ExecContext(clean, q); err != nil {
				t.Error(q, err)
			}
		}
		server.Close()
	})
	return f
}
