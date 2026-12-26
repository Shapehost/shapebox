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
	bootstrap := func(path string, renew bool) error {
		out.Reset()
		args := []string{"bootstrap", "--config", path, "--token-file", token}
		if renew {
			args = append(args, "--renew-expired")
		}
		return run(args, &out)
	}
	refuse := func(path string, renew bool) {
		t.Helper()
		err := bootstrap(path, renew)
		if !errors.Is(err, migrations.ErrRuntimeRole) || out.Len() != 0 {
			t.Fatal("expected runtime role refusal without output")
		}
		if !renew {
			if _, err := os.Lstat(token); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal created a token file")
			}
			var rows int
			if err := f.Runtime.QueryRowContext(ctx, "SELECT count(*) FROM auth_bootstrap").Scan(&rows); err != nil || rows != 0 {
				t.Fatal("refusal changed bootstrap state", err)
			}
		}
	}
	wrong := f
	wrong.RuntimeRole = "other_runtime"
	refuse(splitConfig(t, wrong, true, 0o600), false)
	change := func(stmt string) {
		t.Helper()
		if _, err := f.Owner.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	grant := "GRANT CREATE ON SCHEMA " + f.Schema + " TO " + f.RuntimeRole
	revoke := "REVOKE CREATE ON SCHEMA " + f.Schema + " FROM " + f.RuntimeRole
	change(grant)
	refuse(cfg, false)
	change(revoke)
	if err := bootstrap(cfg, false); err != nil {
		t.Fatal("bootstrap as the runtime role", err)
	}
	before, err := os.ReadFile(token)
	if err != nil || len(before) == 0 {
		t.Fatal("missing issued token", err)
	}
	change("UPDATE auth_bootstrap SET expires_at=clock_timestamp()-interval '1 second'")
	change(grant)
	refuse(cfg, true)
	if after, err := os.ReadFile(token); err != nil || !bytes.Equal(before, after) {
		t.Fatal("refused renewal changed token file")
	}
	var expired bool
	if err := f.Runtime.QueryRowContext(ctx, "SELECT expires_at < clock_timestamp() FROM auth_bootstrap").Scan(&expired); err != nil || !expired {
		t.Fatal("refused renewal changed expiry", err)
	}
	change(revoke)
	if err := bootstrap(cfg, true); err != nil {
		t.Fatal("renewal after role correction", err)
	}
	if after, err := os.ReadFile(token); err != nil || !bytes.Equal(before, after) {
		t.Fatal("renewal changed token file")
	}
	// An unsafe runtime role is refused by name, before anything is applied.
	if _, err := f.Admin.ExecContext(ctx, "GRANT "+f.OwnerRole+" TO "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"db", "migrate", "--config", cfg}, &out)
	if !errors.Is(err, migrations.ErrRuntimeRole) || !strings.Contains(err.Error(), "is a member of the owner") {
		t.Fatal("member of the owner", err)
	}
}
