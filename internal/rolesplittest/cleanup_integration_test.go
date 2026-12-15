//go:build integration

package rolesplittest

import (
	"database/sql"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
)

func TestUnavailableDatabaseFailsSetup(t *testing.T) {
	// A missing private socket must fail the probe, not skip as a non-superuser.
	f := fixtureNames()
	dsn := "postgres://test:private@/postgres?host=" + url.QueryEscape(t.TempDir())
	if err := f.setup(t, dsn); err == nil || err.Error() != "cannot check PostgreSQL superuser status" {
		t.Fatal("expected a redacted connection error")
	}
}

func TestRoleSplitPartialSetupCleanup(t *testing.T) {
	existing := New(t)
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	// Each collision is with a resource owned by this test. The schema case
	// uses PostgreSQL's reserved namespace after creating a new database.
	for _, tc := range []struct {
		name    string
		collide func(*Fixture)
		want    string
	}{
		{"owner", func(f *Fixture) { f.OwnerRole = existing.OwnerRole }, "cannot create owner role"},
		{"runtime", func(f *Fixture) { f.RuntimeRole = existing.RuntimeRole }, "cannot create runtime role"},
		{"database", func(f *Fixture) { f.Database = existing.Database }, "cannot create fixture database"},
		{"schema", func(f *Fixture) { f.Schema = "pg_catalog" }, "cannot create fixture schema"},
	} {
		f := fixtureNames()
		tc.collide(&f)
		t.Run(tc.name, func(t *testing.T) {
			if err := f.setup(t, dsn); err == nil || err.Error() != tc.want {
				t.Fatal("expected redacted error:", tc.want)
			}
		})
		// The subtest's cleanup has now run. Verify both sides of ownership.
		var owner, runtime, database bool
		if err := existing.Admin.QueryRowContext(t.Context(), `
            SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1),
                   EXISTS(SELECT FROM pg_roles WHERE rolname=$2),
                   EXISTS(SELECT FROM pg_database WHERE datname=$3)`, f.OwnerRole, f.RuntimeRole, f.Database).Scan(&owner, &runtime, &database); err != nil {
			t.Fatal("reading catalog after", tc.name)
		}
		if owner != (f.OwnerRole == existing.OwnerRole) || runtime != (f.RuntimeRole == existing.RuntimeRole) || database != (f.Database == existing.Database) {
			t.Fatalf("%s cleanup changed ownership: owner=%v runtime=%v database=%v", tc.name, owner, runtime, database)
		}
	}
}

func TestRuntimeConfigIsIndependent(t *testing.T) {
	f := New(t)
	changed := f.RuntimeConfig()
	changed.User = "unrelated"
	changed.RuntimeParams["search_path"] = "public"
	cfg := f.RuntimeConfig()
	if cfg.User != f.RuntimeRole || cfg.Database != f.Database || cfg.RuntimeParams["search_path"] != f.Schema {
		t.Fatal("runtime config was shared")
	}
	id := stdlib.RegisterConnConfig(cfg)
	defer stdlib.UnregisterConnConfig(id)
	db, err := sql.Open("pgx", id)
	if err != nil {
		t.Fatal("opening registered runtime config")
	}
	defer db.Close()
	var user, database, schema string
	if err := db.QueryRowContext(t.Context(), "SELECT current_user,current_database(),current_setting('search_path')").Scan(&user, &database, &schema); err != nil || user != f.RuntimeRole || database != f.Database || schema != f.Schema {
		t.Fatal("registered config did not connect as fixture runtime")
	}
}
