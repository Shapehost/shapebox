//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// TestPrepareDatabaseRoleSplit pins the control plane's start under the
// SEC-07 role split (Q12, K8): it never migrates; it refuses an owner URL
// file it can open, a schema `shapebox db migrate` has not brought current, and
// a runtime role that could change audit records; and it starts once the
// owner has migrated and granted. Without the split it migrates as before
// and says that the split is off.
func TestPrepareDatabaseRoleSplit(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DatabaseURLFile: filepath.Join(dir, "database-url"), DatabaseRuntimeRole: f.RuntimeRole, MigrationDatabaseURLFile: filepath.Join(dir, "absent", "migration-url")}
	var log bytes.Buffer
	var raw error
	start := func() error {
		log.Reset()
		_, raw = prepareDatabase(ctx, cfg, f.Runtime, 0, &log)
		if raw == nil {
			return nil
		}
		return databaseStartError(raw)
	}
	// Nothing granted, nothing migrated.
	if err := start(); !errors.Is(err, migrations.ErrRuntimeRole) || !strings.Contains(err.Error(), "run shapebox db migrate") {
		t.Fatal("unmigrated start", err)
	}
	var tables int
	if err := f.Admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1`, f.Schema).Scan(&tables); err != nil || tables != 0 {
		t.Fatal("the control plane migrated under the role split", tables, err)
	}
	o, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 2)
	if err != nil {
		t.Fatal(err)
	}
	// Granted, but the ledger lacks the newest migration: not current.
	if _, err = f.Owner.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version=$1`, migrations.Version); err != nil {
		t.Fatal(err)
	}
	if err = start(); !errors.Is(err, errSchemaNotCurrent) {
		t.Fatal("start one migration behind", err)
	}
	embedded := migrations.Embedded()
	newest := embedded[len(embedded)-1]
	if _, err = f.Owner.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,sha256) VALUES($1,$2,$3)`, newest.Version, newest.Name, newest.SHA256); err != nil {
		t.Fatal(err)
	}
	log.Reset()
	floor, err := prepareDatabase(ctx, cfg, f.Runtime, 1, &log)
	if err != nil || floor.Floor != o.Floor || floor.Epoch != 1 || !floor.WouldRefuse() || log.Len() != 0 {
		t.Fatal("start after shapebox db migrate", floor, err, log.String())
	}
	// The owner credential must be out of the control plane's reach. (The
	// test may run as root, which opens any file: a present file is refused.)
	cfg.MigrationDatabaseURLFile = filepath.Join(dir, "migration-url")
	if err = os.WriteFile(cfg.MigrationDatabaseURLFile, []byte("unused\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = start(); !errors.Is(err, errOwnerURLReadable) {
		t.Fatal("readable owner URL", err)
	}
	cfg.MigrationDatabaseURLFile = filepath.Join(dir, "absent", "migration-url")
	// A runtime role that can change audit rows is refused by name.
	if _, err = f.Owner.ExecContext(ctx, "GRANT UPDATE ON audit_events TO "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = start(); !errors.Is(err, migrations.ErrRuntimeRole) || !strings.Contains(err.Error(), "holds UPDATE on audit_events") {
		t.Fatal("writer runtime role", err)
	}
	if _, err = f.Owner.ExecContext(ctx, "REVOKE UPDATE ON audit_events FROM "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = start(); err != nil {
		t.Fatal(err, raw)
	}
	// SEC-91: a runtime role that may create temporary tables is refused.
	if _, err = f.Owner.ExecContext(ctx, "GRANT TEMPORARY ON DATABASE "+f.Database+" TO PUBLIC"); err != nil {
		t.Fatal(err)
	}
	if err = start(); !errors.Is(err, migrations.ErrRuntimeRole) || !strings.Contains(err.Error(), "may create temporary tables") {
		t.Fatal("runtime role with TEMPORARY", err)
	}
	if _, err = f.Owner.ExecContext(ctx, "REVOKE TEMPORARY ON DATABASE "+f.Database+" FROM PUBLIC"); err != nil {
		t.Fatal(err)
	}
	if err = start(); err != nil {
		t.Fatal(err, raw)
	}
	// The audit writer is fixed to the schema seen at start.
	cfg.AuditHeadLockTimeoutMS = 1500
	rec, err := auditRecorder(ctx, cfg, f.Runtime)
	if err != nil || rec.Schema != f.Schema || rec.LockTimeout != 1500*time.Millisecond {
		t.Fatalf("audit recorder %+v %v", rec, err)
	}
	// The configured role must be the one database_url_file logs in as.
	cfg.DatabaseRuntimeRole = f.OwnerRole
	if err = start(); !errors.Is(err, migrations.ErrRuntimeRole) || !strings.Contains(err.Error(), "logs in as "+f.RuntimeRole) {
		t.Fatal("other role", err)
	}

	// Without the split: the start migrates and says the split is off.
	single := rolesplittest.New(t)
	plain := config.Config{DatabaseURLFile: filepath.Join(dir, "database-url")}
	log.Reset()
	if _, err = prepareDatabase(ctx, plain, single.Owner, 0, &log); err != nil || !strings.HasPrefix(log.String(), "audit_role_split: off:") {
		t.Fatal("single-role start", err, log.String())
	}
	if err = migrations.Verify(ctx, single.Owner); err != nil {
		t.Fatal(err)
	}
}

// A runtime database role can be correctly granted while the migration
// history belongs to another build. Startup must stop in either role mode.
func TestDatabaseStartupRefusesIncompatibleHistory(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		version      int64
		want         error
	}{
		{"checksum", "UPDATE schema_migrations SET sha256=repeat('0',64) WHERE version=$1", migrations.Version, migrations.ErrDrift},
		{"future", "INSERT INTO schema_migrations(version,name,sha256) VALUES($1,'future',repeat('1',64))", migrations.Version + 1, migrations.ErrUnknownVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rolesplittest.New(t)
			ctx := t.Context()
			cfg := config.Config{DatabaseRuntimeRole: f.RuntimeRole, MigrationDatabaseURLFile: filepath.Join(t.TempDir(), "absent")}
			if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 1); err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			for range 2 {
				if _, err := prepareDatabase(ctx, cfg, f.Runtime, 1, &log); err != nil {
					t.Fatal("current schema refused", err)
				}
			}
			if _, err := f.Owner.ExecContext(ctx, tc.change, tc.version); err != nil {
				t.Fatal(err)
			}
			_, split := prepareDatabase(ctx, cfg, f.Runtime, 2, &log)
			_, single := prepareDatabase(ctx, config.Config{}, f.Owner, 2, &log)
			for _, err := range []error{split, single} {
				if !errors.Is(err, tc.want) || databaseStartError(err).Error() != "database initialization failed" || log.Len() != 0 {
					t.Fatal("unexpected startup result for incompatible migration history")
				}
			}
			if err := migrations.Verify(ctx, f.Owner); !errors.Is(err, tc.want) {
				t.Fatal("migration history changed", err)
			}
			status, err := migrations.ReadSecurityFloor(ctx, f.Owner)
			if err != nil || status.Floor != 1 {
				t.Fatal("failed start changed security floor", err)
			}
		})
	}
}
