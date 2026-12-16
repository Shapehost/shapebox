//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// An offline config pass says nothing about migration compatibility. Exercise
// this distinction through the operator CLI on a disposable split installation.
func TestInstallPreflightRefusesIncompatibleBootstrap(t *testing.T) {
	for _, tc := range []struct {
		name, change, diagnosis, refusal string
		version                          int64
		incompatibility                  error
	}{
		{"checksum", "UPDATE schema_migrations SET sha256=repeat('0',64) WHERE version=$1", "drift", "checksum differs", migrations.Version, migrations.ErrDrift},
		{"future", "INSERT INTO schema_migrations(version,name,sha256) VALUES($1,'future',repeat('1',64))", "unknown", "newer database", migrations.Version + 1, migrations.ErrUnknownVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rolesplittest.New(t)
			if f.OwnerURL == "" {
				t.Skip("requires a postgres:// test URL")
			}
			path := splitConfig(t, f, true, 0600)
			token := filepath.Join(t.TempDir(), "bootstrap-token")
			migrate := []string{"db", "migrate", "--config", path}
			var out bytes.Buffer
			diagnostics := func(offline bool, want string) {
				t.Helper()
				args := []string{"diagnostics", "--config", path, "--operations", "0"}
				status := "reachable"
				if offline {
					args = append(args, "--offline")
					status = "skipped"
				}
				out.Reset()
				if err := run(args, &out); err != nil {
					t.Fatal(err)
				}
				var bundle controlPlaneBundle
				read := "not_run"
				if want == "current" {
					read = "ok"
				}
				if json.Unmarshal(out.Bytes(), &bundle) != nil || bundle.Database.Status != status || bundle.Database.Schema != want ||
					bundle.Database.RecentOperationsRead != "disabled" || bundle.Database.SecurityFloorRead != read ||
					bundle.Database.AggregatesRead != read || (bundle.Aggregates != nil) != (read == "ok") ||
					(bundle.Release.SecurityFloor != nil) != (read == "ok") {
					t.Fatalf("expected %s/%s with reads %s and operations disabled, got %+v", status, want, read, bundle.Database)
				}
				if strings.Contains(out.String(), path) || strings.Contains(out.String(), "postgres:") {
					t.Fatal("diagnostics exposed configuration data")
				}
			}
			rejectBootstrap := func() {
				t.Helper()
				out.Reset()
				err := run([]string{"bootstrap", "--config", path, "--token-file", token}, &out)
				if err == nil || !strings.Contains(err.Error(), "shapebox db migrate") || out.Len() != 0 {
					t.Fatal("unmigrated bootstrap not cleanly refused")
				}
				if _, err := os.Lstat(token); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("bootstrap touched token path before validating the database")
				}
			}
			diagnostics(true, "unknown")
			rejectBootstrap()
			for range 2 {
				out.Reset()
				if err := run(migrate, &out); err != nil {
					t.Fatal(err)
				}
				diagnostics(false, "current")
			}
			// Change one disposable ledger entry after successful installation.
			// Both diagnostics and the two write-capable commands must leave it alone.
			if _, err := f.Owner.ExecContext(t.Context(), tc.change, tc.version); err != nil {
				t.Fatal(err)
			}
			diagnostics(true, "unknown")
			diagnostics(false, tc.diagnosis)
			rejectBootstrap()
			out.Reset()
			if err := run(migrate, &out); err == nil || !strings.Contains(err.Error(), tc.refusal) || out.Len() != 0 {
				t.Fatal("incompatible migration accepted or misclassified")
			}
			if err := migrations.Verify(t.Context(), f.Runtime); !errors.Is(err, tc.incompatibility) {
				t.Fatal("migration refusal changed recorded schema incompatibility", err)
			}
			var issued int
			if err := f.Owner.QueryRowContext(t.Context(), "SELECT count(*) FROM auth_bootstrap").Scan(&issued); err != nil || issued != 0 {
				t.Fatal("bootstrap record created despite incompatible schema", err)
			}
		})
	}
}

// A current migration ledger does not prove that the configured runtime
// role can read the tables used for capacity reporting.
func TestDiagnosticsPartialRuntimeRead(t *testing.T) {
	f := rolesplittest.New(t)
	if f.OwnerURL == "" {
		t.Skip("requires a postgres:// test URL")
	}
	path := splitConfig(t, f, true, 0600)
	var out bytes.Buffer
	if err := run([]string{"db", "migrate", "--config", path}, &out); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ statement, read string }{
		{"REVOKE SELECT ON outbox_events FROM ", "failed"},
		{"GRANT SELECT ON outbox_events TO ", "ok"},
	} {
		// The role name and tables belong to this isolated fixture.
		if _, err := f.Owner.ExecContext(t.Context(), step.statement+f.RuntimeRole); err != nil {
			t.Fatal("fixture privilege change failed")
		}
		out.Reset()
		if err := run([]string{"diagnostics", "--config", path, "--operations", "0"}, &out); err != nil {
			t.Fatal(err)
		}
		assertNoDiagnosticsSecrets(t, out.String(), path, f.Schema, f.RuntimeRole, f.OwnerRole, "SQLSTATE", "permission denied")
		out.Reset()
		err := run([]string{"diagnostics", "--config", path, "--operations", "0", "--require-reads"}, &out)
		if (err == nil) != (step.read == "ok") {
			t.Fatalf("required reads with aggregate status %s: %v", step.read, err)
		}
		if err != nil {
			assertNoDiagnosticsSecrets(t, err.Error(), path, f.Schema, f.RuntimeRole, f.OwnerRole, "SQLSTATE", "permission denied")
		}
		assertNoDiagnosticsSecrets(t, out.String(), path, f.Schema, f.RuntimeRole, f.OwnerRole, "SQLSTATE", "permission denied")
		var result controlPlaneBundle
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		d := result.Database
		if d.Status != "reachable" || d.Schema != "current" || d.RecentOperationsRead != "disabled" ||
			d.SecurityFloorRead != "ok" || result.Release.SecurityFloor == nil ||
			d.AggregatesRead != step.read || (result.Aggregates != nil) != (step.read == "ok") {
			t.Fatalf("expected aggregate read %s with independently verified floor, got %+v", step.read, d)
		}
	}
}
