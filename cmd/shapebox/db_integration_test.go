//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// splitConfig writes a control-plane configuration whose database_url_file
// is the runtime URL and, if split, whose migration_database_url_file is the
// owner URL.
func splitConfig(t *testing.T, f rolesplittest.Fixture, split bool, ownerMode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := config.Config{Listen: "127.0.0.1:18443", ExternalOrigin: "http://127.0.0.1:18443", DevLoopback: true, DatabaseURLFile: filepath.Join(dir, "database-url")}
	if err := os.WriteFile(c.DatabaseURLFile, []byte(f.RuntimeURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if split {
		c.DatabaseRuntimeRole, c.MigrationDatabaseURLFile = f.RuntimeRole, filepath.Join(dir, "migration-url")
		if err := os.WriteFile(c.MigrationDatabaseURLFile, []byte(f.OwnerURL+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(c.MigrationDatabaseURLFile, ownerMode); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(c)
	path := filepath.Join(dir, "control-plane.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDBMigrateCommand: `shapebox db migrate` migrates as the owner role and
// grants the runtime role (SEC-07 Q12), prints no URL or password, is
// idempotent, and refuses a configuration without the split and an owner URL
// file that is not private. `shapebox bootstrap` with the split never migrates:
// it refuses an unmigrated schema and issues the token as the runtime role
// once the schema is current.
func TestDBMigrateCommand(t *testing.T) {
	f := rolesplittest.New(t)
	if f.OwnerURL == "" {
		t.Skip("the test database URL must be a postgres:// URL")
	}
	ctx := context.Background()
	var out bytes.Buffer
	if err := run([]string{"db", "migrate", "--config", splitConfig(t, f, false, 0)}, &out); err == nil || !strings.Contains(err.Error(), "no database role split") {
		t.Fatal("single-role configuration", err)
	}
	if err := run([]string{"db", "migrate", "--config", splitConfig(t, f, true, 0o644)}, &out); err == nil || !strings.Contains(err.Error(), "migration database URL file rejected") {
		t.Fatal("readable owner URL file", err)
	}
	for _, args := range [][]string{{"db"}, {"db", "migrate"}, {"db", "upgrade", "--config", "x"}, {"db", "migrate", "--config", "x", "extra"}} {
		if err := run(args, &out); err == nil || !strings.Contains(err.Error(), "usage: shapebox db migrate") {
			t.Fatal(args, err)
		}
	}
	cfg := splitConfig(t, f, true, 0o600)
	token := filepath.Join(t.TempDir(), "bootstrap-token")
	if err := run([]string{"bootstrap", "--config", cfg, "--token-file", token}, &out); err == nil || !strings.Contains(err.Error(), "shapebox db migrate") {
		t.Fatal("bootstrap before migrate", err)
	}
	var tables int
	if err := f.Admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1`, f.Schema).Scan(&tables); err != nil || tables != 0 {
		t.Fatal("bootstrap migrated with the runtime role", tables, err)
	}
	for i := 0; i < 2; i++ {
		out.Reset()
		if err := run([]string{"db", "migrate", "--config", cfg}, &out); err != nil {
			t.Fatal(err)
		}
		var got struct {
			Version int64  `json:"migrated_version"`
			Role    string `json:"runtime_role"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Version != migrations.Version || got.Role != f.RuntimeRole {
			t.Fatal(out.String(), err)
		}
		if strings.Contains(out.String(), "postgres://") || strings.Contains(out.String(), "pw") {
			t.Fatal("output carries a credential", out.String())
		}
	}
	if err := migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"bootstrap", "--config", cfg, "--token-file", token}, &out); err != nil {
		t.Fatal("bootstrap as the runtime role", err)
	}
	// An unsafe runtime role is refused by name, before anything is applied.
	if _, err := f.Admin.ExecContext(ctx, "GRANT "+f.OwnerRole+" TO "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"db", "migrate", "--config", cfg}, &out)
	if !errors.Is(err, migrations.ErrRuntimeRole) || !strings.Contains(err.Error(), "is a member of the owner") {
		t.Fatal("member of the owner", err)
	}
}
