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
	// Each history table becomes mandatory only once its migration commits.
	for _, version := range []int{103, 104, 106, 111} {
		if err := applyWith(ctx, f.Owner, migrationPlan()[:version], func(ctx context.Context, tx *sql.Tx) error {
			return grantRuntime(ctx, tx, f.RuntimeRole)
		}); err != nil {
			t.Fatal(version, err)
		}
		check()
	}
	applyGrants()
	owner(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','First')`)
	if _, err := f.Runtime.ExecContext(ctx, `
 INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES('first.test','p',decode(repeat('a',64),'hex'));
 INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id)
 SELECT repeat('b',32),project_id,installation,registration,1,'https://app.first.test','admin'
 FROM preview_customer_sites;
 INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 SELECT binding_id,actor_id,1700000000,1700000060,decode(repeat('c',64),'hex') FROM preview_customer_reservations;
 INSERT INTO preview_customer_proofs(binding_id,actor_id,observed_at,verified_at,receipt_digest,issued_at,expires_at)
 SELECT binding_id,actor_id,1700000030,1700000040,decode(repeat('d',64),'hex'),issued_at,expires_at FROM preview_customer_challenges;
 INSERT INTO preview_customer_withdrawals(binding_id,actor_id,reason)
 SELECT binding_id,actor_id,'revoked' FROM preview_customer_reservations`); err != nil {
		t.Fatal("runtime append", err)
	}
	drift := func(reason string) {
		t.Helper()
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), reason)
		_, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
		refused(t, err, reason)
	}
	for _, table := range []struct{ name, column, value string }{
		{"preview_customer_sites", "registration", "first.test"},
		{"preview_customer_reservations", "registration", "first.test"},
		{"preview_customer_challenges", "actor_id", "admin"},
		{"preview_customer_proofs", "actor_id", "admin"},
		{"preview_customer_withdrawals", "actor_id", "admin"},
	} {
		name, column := table.name, table.column
		// Check actual role privileges independently of the retention
		// triggers, which return 23514 even when the owner runs the query.
		checkAccess := func() {
			t.Helper()
			var ok bool
			if err := f.Runtime.QueryRowContext(ctx, `SELECT has_table_privilege($1::text,'INSERT')
 AND count(*)=1 AND min(`+column+`)=$2 FROM `+name, name, table.value).Scan(&ok); err != nil || !ok {
				t.Fatal(name, "expected runtime read and append", err)
			}
			for _, query := range []string{
				"UPDATE " + name + " SET " + column + "='other.test'",
				"DELETE FROM " + name,
				"TRUNCATE " + name + " CASCADE",
			} {
				if _, err := f.Runtime.ExecContext(ctx, query); sqlState(err) != "42501" {
					t.Fatalf("%s: expected insufficient privilege, got %v", query, err)
				}
			}
		}
		checkAccess()
		owner("GRANT UPDATE (" + column + ") ON " + name + " TO PUBLIC")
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
