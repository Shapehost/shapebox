//go:build integration && linux

package m3teardown

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestRealPostgresAdapter drives the real psql, pg_dump, pg_restore and drop
// command lines of the host adapter against a disposable local PostgreSQL
// cluster, with the exact pinned role and database names. It mutates the
// cluster and the filesystem, so it only runs inside a disposable container
// with M3_TEARDOWN_PG_CONTAINER=1 as root.
func TestRealPostgresAdapter(t *testing.T) {
	if os.Getenv("M3_TEARDOWN_PG_CONTAINER") != "1" || os.Geteuid() != 0 {
		t.Skip("set M3_TEARDOWN_PG_CONTAINER=1 inside the disposable PostgreSQL container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	create := `CREATE ROLE "` + DatabaseRole + `" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE DATABASE "` + DatabaseName + `" OWNER "` + DatabaseRole + `" TEMPLATE template0 ENCODING 'UTF8';
REVOKE ALL ON DATABASE "` + DatabaseName + `" FROM PUBLIC;
`
	if _, err := psql(ctx, "postgres", create); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig("host=/var/run/postgresql user=postgres dbname=" + DatabaseName)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["role"] = DatabaseRole
	db := stdlib.OpenDB(*config)
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	db.Close()
	h := linuxHost{}
	cat, err := h.Catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !cat.DatabaseExists || !cat.RoleExists || cat.DatabaseOwner != DatabaseRole || !cat.RoleLogin || cat.RolePrivileged || len(cat.RoleDatabases) != 1 || len(cat.RoleMembership) != 0 || cat.Connections != 0 {
		t.Fatalf("catalog %+v", cat)
	}
	cp, err := h.ControlPlane(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !cp.SchemaMigrationsComplete || cp.PublicTables < 50 || len(cp.Nodes) != 0 {
		t.Fatalf("control plane %+v", cp)
	}
	if err = os.MkdirAll(StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(Stage)
	f, err := os.OpenFile(StateDir+"/"+dumpPartialName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = h.DumpDatabase(ctx, &limitWriter{w: f})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	e := Production(h)
	d, err := e.verifyDump(ctx, &Manifest{ControlPlane: cp}, StateDir+"/"+dumpPartialName)
	if err != nil {
		t.Fatal(err)
	}
	if d.Tables != cp.PublicTables || d.TableData < 3 {
		t.Fatalf("dump %+v", d)
	}
	if err = h.DropDatabase(ctx, "database"); err != nil {
		t.Fatal(err)
	}
	if err = h.DropDatabase(ctx, "role"); err != nil {
		t.Fatal(err)
	}
	if cat, err = h.Catalog(ctx); err != nil || cat.DatabaseExists || cat.RoleExists {
		t.Fatalf("drop left %+v %v", cat, err)
	}
	if out, err := exec.Command("/usr/bin/pg_restore", "--list", StateDir+"/"+dumpPartialName).Output(); err != nil || len(out) == 0 {
		t.Fatal("dump unreadable after drop", err)
	}
}
