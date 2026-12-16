//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"testing"

	"github.com/shapehost/shapebox/internal/rolesplittest"
)

func TestRuntimeRolePreviewCustomerReservations(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if err := applyWith(ctx, f.Owner, migrationPlan()[:103], func(ctx context.Context, tx *sql.Tx) error {
		return grantRuntime(ctx, tx, f.RuntimeRole)
	}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if err := CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	applyGrants := func() {
		t.Helper()
		if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
			t.Fatal(err)
		}
		check()
	}
	owner := func(query string) {
		t.Helper()
		if _, err := f.Owner.ExecContext(ctx, query); err != nil {
			t.Fatal(query, err)
		}
	}
	check() // Version 103 has neither table.
	applyGrants()
	owner(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','First')`)
	if _, err := f.Runtime.ExecContext(ctx, `
 INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES('first.test','p',decode(repeat('a',64),'hex'));
 INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id)
 SELECT repeat('b',32),project_id,installation,registration,1,'https://app.first.test','admin'
 FROM preview_customer_sites`); err != nil {
		t.Fatal("runtime append", err)
	}
	drift := func(reason string) {
		t.Helper()
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), reason)
		_, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
		refused(t, err, reason)
	}
	for _, name := range []string{"preview_customer_sites", "preview_customer_reservations"} {
		// Check actual role privileges independently of the retention
		// triggers, which return 23514 even when the owner runs the query.
		checkAccess := func() {
			t.Helper()
			var ok bool
			if err := f.Runtime.QueryRowContext(ctx, `SELECT has_table_privilege($1::text,'INSERT')
 AND count(*)=1 AND min(registration)='first.test' FROM `+name, name).Scan(&ok); err != nil || !ok {
				t.Fatal(name, "expected runtime read and append", err)
			}
			for _, query := range []string{
				"UPDATE " + name + " SET registration='other.test'",
				"DELETE FROM " + name,
				"TRUNCATE " + name + " CASCADE",
			} {
				if _, err := f.Runtime.ExecContext(ctx, query); sqlState(err) != "42501" {
					t.Fatalf("%s: expected insufficient privilege, got %v", query, err)
				}
			}
		}
		checkAccess()
		owner("GRANT UPDATE (registration) ON " + name + " TO PUBLIC")
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), "holds UPDATE on "+name)
		applyGrants()
		owner("GRANT DELETE ON " + name + " TO PUBLIC")
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), "holds DELETE on "+name)
		applyGrants()
		checkAccess()

		owner("ALTER TABLE " + name + " RENAME TO displaced")
		drift("preview table " + name + " is missing")
		owner("CREATE VIEW " + name + " AS SELECT * FROM displaced")
		drift("preview relation " + name + " is not an ordinary table")
		owner("DROP VIEW " + name)
		owner("ALTER TABLE displaced RENAME TO " + name)
		check()
		checkAccess()
	}
}
