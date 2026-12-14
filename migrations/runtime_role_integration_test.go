//go:build integration

package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/rolesplittest"
)

// auditRoleSplitVersion is this migration's number. If another migration
// takes it first, renumber the file, this constant and the plan entry
// together.
const auditRoleSplitVersion = 92

// TestAuditRoleSplitMigration pins 0092's identity and upgrades a version-91
// schema whose audit tables carry a PUBLIC grant: the grant is gone and no
// row changed.
func TestAuditRoleSplitMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := auditRoleSplitVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "audit_role_split" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(auditRoleSplitSQL))) || Version92SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version91SHA256 || Version91SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendRecoveryProbeSQL))) {
		t.Fatal("migration 91 identity changed")
	}
	if err := apply(ctx, db, plan[:v-1]); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`GRANT ALL ON audit_events TO PUBLIC`, `GRANT UPDATE (details) ON audit_events TO PUBLIC`, `GRANT ALL ON audit_chain_head TO PUBLIC`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	publicGrants := func() int {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_class c, aclexplode(c.relacl) a WHERE c.oid IN ('audit_events'::regclass,'audit_chain_head'::regclass) AND a.grantee=0)+(SELECT count(*) FROM pg_attribute t, aclexplode(t.attacl) a WHERE t.attrelid='audit_events'::regclass AND a.grantee=0)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if publicGrants() == 0 {
		t.Fatal("fixture grants nothing to PUBLIC")
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if n := publicGrants(); n != 0 {
		t.Fatalf("%d PUBLIC grants left on the audit tables", n)
	}
	var seq int64
	if err := db.QueryRowContext(ctx, `SELECT seq FROM audit_chain_head`).Scan(&seq); err != nil || seq != 0 {
		t.Fatal("head changed", seq, err)
	}
}

// splitDatabase migrates a role-split fixture as its owner and returns it.
func splitDatabase(t *testing.T) (rolesplittest.Fixture, context.Context) {
	t.Helper()
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if err := CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	return f, ctx
}

func sqlState(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

func refused(t *testing.T, err error, reason string) {
	t.Helper()
	var r *RuntimeRoleError
	if !errors.Is(err, ErrRuntimeRole) || !errors.As(err, &r) || !strings.Contains(r.Reason, reason) {
		t.Fatalf("want a runtime role refusal containing %q, got %v", reason, err)
	}
}

// runtimeGrants is every privilege the runtime role holds in the schema,
// table and column level, as sorted text.
func runtimeGrants(t *testing.T, ctx context.Context, f rolesplittest.Fixture) string {
	t.Helper()
	var out string
	if err := f.Admin.QueryRowContext(ctx, `SELECT coalesce(string_agg(x,',' ORDER BY x COLLATE "C"),'') FROM (
 SELECT c.relname||':'||a.privilege_type x FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace, aclexplode(c.relacl) a WHERE n.nspname=$1 AND a.grantee=$2::regrole
 UNION ALL SELECT c.relname||'.'||t.attname||':'||a.privilege_type FROM pg_attribute t JOIN pg_class c ON c.oid=t.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace, aclexplode(t.attacl) a WHERE n.nspname=$1 AND a.grantee=$2::regrole
 UNION ALL SELECT 'schema:'||a.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname=$1 AND a.grantee=$2::regrole) g`, f.Schema, f.RuntimeRole).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRuntimeRoleCannotChangeAuditRecords is the K8/Q12 control: through its
// own credential the control plane's runtime role appends an event and
// advances the head, and every way to change or remove an audit row, to
// switch the append-only triggers off or to become their owner is refused
// by PostgreSQL's privilege system (SQLSTATE 42501), not by the triggers.
func TestRuntimeRoleCannotChangeAuditRecords(t *testing.T) {
	f, ctx := splitDatabase(t)
	rt := f.Runtime
	zero := strings.Repeat("00", 32)
	hash := strings.Repeat("ab", 32)
	if _, err := rt.ExecContext(ctx, `INSERT INTO audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,prev_hash,row_hash) VALUES(1,repeat('a',32),1,clock_timestamp(),'system','test','none','','\x'::bytea,false,'node.revoke','succeeded','','','node','n','','','{}',decode($1,'hex'),decode($2,'hex'))`, zero, hash); err != nil {
		t.Fatal("runtime role append", err)
	}
	if _, err := rt.ExecContext(ctx, `UPDATE audit_chain_head SET seq=1,row_hash=decode($1,'hex')`, hash); err != nil {
		t.Fatal("runtime role head advance", err)
	}
	// Ordinary tables keep the DML the control plane uses.
	for _, q := range []string{`INSERT INTO projects(id,name) VALUES('p','P')`, `UPDATE projects SET name='Q' WHERE id='p'`, `DELETE FROM projects WHERE id='p'`} {
		if _, err := rt.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	denied := []string{
		`UPDATE audit_events SET details='{"x":1}'`,
		`UPDATE audit_events SET seq=seq`,
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`TRUNCATE audit_events, audit_chain_head`,
		`INSERT INTO audit_chain_head(singleton,seq,row_hash) VALUES(true,0,'\x00')`,
		`DELETE FROM audit_chain_head`,
		`TRUNCATE audit_chain_head`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_truncate`,
		`ALTER TABLE audit_events DISABLE TRIGGER ALL`,
		`ALTER TABLE audit_chain_head DISABLE TRIGGER audit_chain_head_advance`,
		`DROP TRIGGER audit_events_append_only ON audit_events`,
		`CREATE OR REPLACE FUNCTION refuse_audit_change() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN OLD; END$$`,
		`CREATE FUNCTION audit_noop() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NULL; END$$`,
		`CREATE TRIGGER audit_skip BEFORE DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_audit_change()`,
		`ALTER TABLE audit_events OWNER TO CURRENT_USER`,
		`DROP TABLE audit_events`,
		`ALTER TABLE audit_events RENAME TO audit_events_old`,
		`CREATE TABLE audit_shadow(seq bigint)`,
		`SET session_replication_role = replica`,
		`SET ROLE ` + f.OwnerRole,
		`UPDATE schema_migrations SET name=name`,
		`DELETE FROM schema_migrations WHERE version=92`,
		`UPDATE release_security_floor SET security_floor=security_floor`,
		`TRUNCATE projects`,
	}
	for _, q := range denied {
		if _, err := rt.ExecContext(ctx, q); sqlState(err) != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", q, err)
		}
	}
	// A grant by a non-owner is a no-op with a warning, never a privilege.
	rt.ExecContext(ctx, `GRANT UPDATE, DELETE, TRUNCATE ON audit_events TO CURRENT_USER`)
	var update bool
	if err := rt.QueryRowContext(ctx, `SELECT has_table_privilege('audit_events','UPDATE,DELETE,TRUNCATE,TRIGGER')`).Scan(&update); err != nil || update {
		t.Fatal("runtime role granted itself a write privilege", update, err)
	}
	// The head trigger still refuses moving the head back.
	if _, err := rt.ExecContext(ctx, `UPDATE audit_chain_head SET seq=0,row_hash=decode($1,'hex')`, zero); sqlState(err) != "23514" {
		t.Fatal("head moved back", err)
	}
	var rows int
	var got string
	if err := f.Admin.QueryRowContext(ctx, `SELECT count(*),string_agg(encode(row_hash,'hex')||details::text,'') FROM `+f.Schema+`.audit_events`).Scan(&rows, &got); err != nil || rows != 1 || got != hash+"{}" {
		t.Fatal("audit rows changed", rows, got, err)
	}
	if err := CheckRuntimeRole(ctx, rt, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
}

// TestApplyForRuntimeReconcilesPrivileges: a second run changes nothing; a
// privilege added by hand (or lost) makes the start check refuse, and the
// next ApplyForRuntime puts back exactly the reconciled set.
func TestApplyForRuntimeReconcilesPrivileges(t *testing.T) {
	f, ctx := splitDatabase(t)
	want := runtimeGrants(t, ctx, f)
	for _, table := range []string{"node_service_upgrades", "node_upgrade_heads", "node_upgrade_outcomes"} {
		for _, verb := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			allowed := verb != "DELETE" && (verb != "UPDATE" || table != "node_service_upgrades")
			if strings.Contains(","+want+",", ","+table+":"+verb+",") != allowed {
				t.Fatalf("unexpected %s privilege on %s", verb, table)
			}
		}
	}
	for _, p := range []string{"audit_events:INSERT", "audit_events:SELECT", "audit_chain_head:SELECT", "audit_chain_head:UPDATE", "schema_migrations:SELECT", "release_security_floor:SELECT", "projects:DELETE", "projects:INSERT", "projects:SELECT", "projects:UPDATE", "node_inventory:SELECT", "schema:USAGE"} {
		if !strings.Contains(","+want+",", ","+p+",") {
			t.Fatalf("runtime grants lack %s: %s", p, want)
		}
	}
	for _, p := range []string{"audit_events:UPDATE", "audit_events:DELETE", "audit_chain_head:INSERT", "audit_chain_head:DELETE", "schema_migrations:UPDATE", ":TRUNCATE", ":TRIGGER", ":REFERENCES", "schema:CREATE"} {
		if strings.Contains(want, p) {
			t.Fatalf("runtime grants hold %s: %s", p, want)
		}
	}
	if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if got := runtimeGrants(t, ctx, f); got != want {
		t.Fatalf("second run changed the grants:\n%s\nwant\n%s", got, want)
	}
	rt := quoteIdent(f.RuntimeRole)
	cases := []struct{ grant, reason string }{
		{"GRANT UPDATE (envelope) ON node_service_upgrades TO " + rt, "holds UPDATE on node_service_upgrades"},
		{"GRANT DELETE ON node_upgrade_outcomes TO PUBLIC", "holds DELETE on node_upgrade_outcomes"},
		{"GRANT DELETE ON node_upgrade_heads TO " + rt, "holds DELETE on node_upgrade_heads"},
		{"GRANT UPDATE ON audit_events TO " + rt, "holds UPDATE on audit_events"},
		{"GRANT UPDATE (details) ON audit_events TO " + rt, "holds UPDATE on audit_events"},
		{"GRANT DELETE ON audit_events TO " + rt, "holds DELETE on audit_events"},
		{"GRANT TRUNCATE ON audit_events TO " + rt, "holds TRUNCATE on audit_events"},
		{"GRANT TRIGGER ON audit_events TO " + rt, "holds TRIGGER on audit_events"},
		{"GRANT REFERENCES ON audit_events TO " + rt, "holds REFERENCES on audit_events"},
		{"GRANT UPDATE ON audit_events TO PUBLIC", "holds UPDATE on audit_events"},
		{"GRANT INSERT ON audit_chain_head TO " + rt, "holds INSERT on audit_chain_head"},
		{"GRANT DELETE ON audit_chain_head TO " + rt, "holds DELETE on audit_chain_head"},
		{"GRANT TRUNCATE ON projects TO " + rt, "holds TRUNCATE on projects"},
		{"GRANT TRUNCATE ON projects TO PUBLIC", "holds TRUNCATE on projects"},
		{"GRANT UPDATE ON schema_migrations TO " + rt, "holds UPDATE on schema_migrations"},
		{"GRANT INSERT ON release_security_floor TO " + rt, "holds INSERT on release_security_floor"},
		{"GRANT CREATE ON SCHEMA " + f.Schema + " TO " + rt, "has CREATE on schema"},
		{"GRANT CREATE ON SCHEMA " + f.Schema + " TO PUBLIC", "has CREATE on schema"},
		{"REVOKE INSERT ON projects FROM " + rt, "lacks privileges (projects INSERT); run shapebox db migrate"},
		{"REVOKE INSERT ON audit_events FROM " + rt, "lacks privileges (audit_events INSERT); run shapebox db migrate"},
		{"REVOKE UPDATE ON audit_chain_head FROM " + rt, "lacks privileges (audit_chain_head UPDATE); run shapebox db migrate"},
		{"REVOKE USAGE ON SCHEMA " + f.Schema + " FROM " + rt, "lacks USAGE on every schema of its search_path"},
		// SEC-91: TEMPORARY on the database, which CREATE DATABASE gives
		// PUBLIC, is revoked by the run and refused by the start.
		{"GRANT TEMPORARY ON DATABASE " + f.Database + " TO " + rt, "runtime role " + f.RuntimeRole + " may create temporary tables"},
		{"GRANT TEMPORARY ON DATABASE " + f.Database + " TO PUBLIC", "runtime role " + f.RuntimeRole + " may create temporary tables"},
	}
	for _, c := range cases {
		if _, err := f.Owner.ExecContext(ctx, c.grant); err != nil {
			t.Fatal(c.grant, err)
		}
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), c.reason)
		if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
			t.Fatal(c.grant, err)
		}
		if err := CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
			t.Fatal(c.grant, err)
		}
		if got := runtimeGrants(t, ctx, f); got != want {
			t.Fatalf("%s: reconciled grants differ:\n%s\nwant\n%s", c.grant, got, want)
		}
	}
	var public int
	if err := f.Admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace, aclexplode(c.relacl) a WHERE n.nspname=$1 AND a.grantee=0 AND a.privilege_type IN ('TRUNCATE','REFERENCES','TRIGGER')`, f.Schema).Scan(&public); err != nil || public != 0 {
		t.Fatal("PUBLIC keeps a forbidden privilege", public, err)
	}
	var temporary int
	if err := f.Admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_database d, aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) a WHERE d.datname=current_database() AND a.grantee IN (0,$1::regrole) AND a.privilege_type='TEMPORARY'`, f.RuntimeRole).Scan(&temporary); err != nil || temporary != 0 {
		t.Fatal("PUBLIC or the runtime role keeps TEMPORARY on the database", temporary, err)
	}
	// Sequences: USAGE and SELECT only; UPDATE (setval) refuses the start.
	if _, err := f.Owner.ExecContext(ctx, "CREATE SEQUENCE review_seq"); err != nil {
		t.Fatal(err)
	}
	refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), "lacks privileges (review_seq USAGE)")
	for _, c := range []struct{ grant, reason string }{
		{"GRANT UPDATE ON SEQUENCE review_seq TO " + rt, "has UPDATE on sequence review_seq"},
		{"GRANT UPDATE ON SEQUENCE review_seq TO PUBLIC", "has UPDATE on sequence review_seq"},
		{"REVOKE USAGE ON SEQUENCE review_seq FROM " + rt, "lacks privileges (review_seq USAGE)"},
	} {
		if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
			t.Fatal(err)
		}
		if err := CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
			t.Fatal(c.grant, "before", err)
		}
		if _, err := f.Owner.ExecContext(ctx, c.grant); err != nil {
			t.Fatal(c.grant, err)
		}
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), c.reason)
	}
	if _, err := f.Runtime.ExecContext(ctx, "SELECT nextval('review_seq')"); err == nil {
		t.Fatal("nextval without USAGE")
	}
	if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Runtime.ExecContext(ctx, "SELECT nextval('review_seq')"); err != nil {
		t.Fatal("nextval with USAGE", err)
	}
	if _, err := f.Runtime.ExecContext(ctx, "SELECT setval('review_seq', 1)"); sqlState(err) != "42501" {
		t.Fatal("setval", err)
	}
}

// TestRuntimeRoleRefusals: role attributes, memberships and schema objects
// that no grant can make safe are refused by both the migration run and the
// start check, and the migration run then changes nothing.
func TestRuntimeRoleRefusals(t *testing.T) {
	f, ctx := splitDatabase(t)
	want := runtimeGrants(t, ctx, f)
	var database string
	if err := f.Admin.QueryRowContext(ctx, `SELECT quote_ident(current_database())`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	admin := func(q string) {
		t.Helper()
		if _, err := f.Admin.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	owner := func(q string) {
		t.Helper()
		if _, err := f.Owner.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	cases := []struct {
		name, reason string
		setup, undo  func()
	}{
		{"superuser", "is a superuser", func() { admin("ALTER ROLE " + f.RuntimeRole + " SUPERUSER") }, func() { admin("ALTER ROLE " + f.RuntimeRole + " NOSUPERUSER") }},
		{"createrole", "has CREATEROLE", func() { admin("ALTER ROLE " + f.RuntimeRole + " CREATEROLE") }, func() { admin("ALTER ROLE " + f.RuntimeRole + " NOCREATEROLE") }},
		{"member of the owner", "is a member of the owner", func() { admin("GRANT " + f.OwnerRole + " TO " + f.RuntimeRole) }, func() { admin("REVOKE " + f.OwnerRole + " FROM " + f.RuntimeRole) }},
		{"member of the owner without inherit", "is a member of the owner", func() { admin("GRANT " + f.OwnerRole + " TO " + f.RuntimeRole + " WITH INHERIT FALSE") }, func() { admin("REVOKE " + f.OwnerRole + " FROM " + f.RuntimeRole) }},
		{"server file reader", "is a member of pg_read_server_files", func() { admin("GRANT pg_read_server_files TO " + f.RuntimeRole) }, func() { admin("REVOKE pg_read_server_files FROM " + f.RuntimeRole) }},
		{"server program", "is a member of pg_execute_server_program", func() { admin("GRANT pg_execute_server_program TO " + f.RuntimeRole) }, func() { admin("REVOKE pg_execute_server_program FROM " + f.RuntimeRole) }},
		{"session_replication_role", "may set session_replication_role", func() { admin("GRANT SET ON PARAMETER session_replication_role TO " + f.RuntimeRole) }, func() { admin("REVOKE SET ON PARAMETER session_replication_role FROM " + f.RuntimeRole) }},
		{"unknown audit table", "audit relation audit_extra has no runtime privileges", func() { owner("CREATE TABLE audit_extra(id int)") }, func() { owner("DROP TABLE audit_extra") }},
		{"view over an audit table", "view events_view reads an audit table", func() { owner("CREATE VIEW events_view AS SELECT seq FROM audit_events") }, func() { owner("DROP VIEW events_view") }},
		{"member of a superuser role without inherit", "a superuser or CREATEROLE role", func() {
			admin("CREATE ROLE " + f.RuntimeRole + "_su NOLOGIN SUPERUSER")
			admin("GRANT " + f.RuntimeRole + "_su TO " + f.RuntimeRole + " WITH INHERIT FALSE")
		}, func() { admin("DROP ROLE " + f.RuntimeRole + "_su") }},
		{"member of a createrole role", "a superuser or CREATEROLE role", func() {
			admin("CREATE ROLE " + f.RuntimeRole + "_cr NOLOGIN CREATEROLE")
			admin("GRANT " + f.RuntimeRole + "_cr TO " + f.RuntimeRole)
		}, func() { admin("DROP ROLE " + f.RuntimeRole + "_cr") }},
		{"create on the database", "has CREATE on the database", func() { admin("GRANT CREATE ON DATABASE " + database + " TO " + f.RuntimeRole) }, func() { admin("REVOKE CREATE ON DATABASE " + database + " FROM " + f.RuntimeRole) }},
		// SEC-91: a temporary table created after SET ROLE stays in the
		// session's pg_temp, so a reachable role with TEMPORARY is refused
		// even without INHERIT.
		{"member of a role with TEMPORARY without inherit", "is a member of " + f.RuntimeRole + "_tmp, which may create temporary tables", func() {
			admin("CREATE ROLE " + f.RuntimeRole + "_tmp NOLOGIN")
			admin("GRANT TEMPORARY ON DATABASE " + database + " TO " + f.RuntimeRole + "_tmp")
			admin("GRANT " + f.RuntimeRole + "_tmp TO " + f.RuntimeRole + " WITH INHERIT FALSE")
		}, func() {
			admin("REVOKE TEMPORARY ON DATABASE " + database + " FROM " + f.RuntimeRole + "_tmp")
			admin("DROP ROLE " + f.RuntimeRole + "_tmp")
		}},
		// The run can revoke TEMPORARY from PUBLIC only as the database
		// owner; otherwise it refuses and applies nothing.
		{"database not owned by the migration role", "runtime role " + f.RuntimeRole + " may create temporary tables", func() {
			admin("ALTER DATABASE " + database + " OWNER TO CURRENT_USER")
			admin("GRANT TEMPORARY ON DATABASE " + database + " TO PUBLIC")
		}, func() {
			admin("REVOKE TEMPORARY ON DATABASE " + database + " FROM PUBLIC")
			admin("ALTER DATABASE " + database + " OWNER TO " + f.OwnerRole)
		}},
		{"runtime-owned trigger function", "is a member of the owner of function check_audit_chain_head", func() {
			admin("ALTER FUNCTION " + f.Schema + ".check_audit_chain_head() OWNER TO " + f.RuntimeRole)
		}, func() { admin("ALTER FUNCTION " + f.Schema + ".check_audit_chain_head() OWNER TO " + f.OwnerRole) }},
		{"unpinned audit trigger function", "audit trigger function check_audit_event_link has no pinned search_path", func() {
			owner("ALTER FUNCTION check_audit_event_link() RESET search_path")
		}, func() { owner("ALTER FUNCTION check_audit_event_link() SET search_path = " + f.Schema + ", pg_temp") }},
		{"audit trigger function searching pg_temp first", "audit trigger function check_audit_chain_head has no pinned search_path", func() {
			owner("ALTER FUNCTION check_audit_chain_head() SET search_path = pg_temp, " + f.Schema)
		}, func() { owner("ALTER FUNCTION check_audit_chain_head() SET search_path = " + f.Schema + ", pg_temp") }},
		{"security definer function", "function definer_fn is SECURITY DEFINER", func() {
			owner("CREATE FUNCTION definer_fn() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
		}, func() { owner("DROP FUNCTION definer_fn()") }},
	}
	for _, c := range cases {
		c.setup()
		refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), c.reason)
		_, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
		refused(t, err, c.reason)
		c.undo()
		if err = CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
			t.Fatal(c.name, "after undo", err)
		}
		if got := runtimeGrants(t, ctx, f); got != want {
			t.Fatalf("%s: a refused run changed the grants", c.name)
		}
	}
	// Who the role is.
	refused(t, CheckRuntimeRole(ctx, f.Runtime, f.OwnerRole), "logs in as "+f.RuntimeRole+", not the configured runtime role "+f.OwnerRole)
	refused(t, CheckRuntimeRole(ctx, f.Owner, f.OwnerRole), "is a member of the owner")
	_, err := ApplyForRuntime(ctx, f.Owner, f.OwnerRole, 0)
	refused(t, err, "is the migration role")
	_, err = ApplyForRuntime(ctx, f.Owner, "ac_missing_role_x", 0)
	refused(t, err, "does not exist")
	for _, bad := range []string{`Bad`, `a"b`, `a b`, ``, strings.Repeat("a", 64)} {
		_, err = ApplyForRuntime(ctx, f.Owner, bad, 0)
		refused(t, err, "lower-case unquoted identifier")
		refused(t, CheckRuntimeRole(ctx, f.Runtime, bad), "lower-case unquoted identifier")
	}
	// A relation the migration role does not own cannot be granted on; the
	// run refuses instead of skipping it with a warning.
	admin("CREATE TABLE " + f.Schema + ".foreign_owned(id int)")
	_, err = ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
	refused(t, err, "does not own foreign_owned")
	admin("DROP TABLE " + f.Schema + ".foreign_owned")
	// A table owned by the runtime role is refused by both.
	admin("CREATE TABLE " + f.Schema + ".runtime_owned(id int)")
	admin("ALTER TABLE " + f.Schema + ".runtime_owned OWNER TO " + f.RuntimeRole)
	refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), "is a member of the owner of runtime_owned")
	_, err = ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
	refused(t, err, "is a member of the owner of runtime_owned")
	admin("DROP TABLE " + f.Schema + ".runtime_owned")
	if got := runtimeGrants(t, ctx, f); got != want {
		t.Fatal("refusals changed the grants")
	}
}

// TestApplyForRuntimeMigratesAndRaisesTheFloor: on an empty owned schema the
// run applies every migration, raises the floor in the same transaction, and
// a refused grant rolls the whole run back.
func TestApplyForRuntimeMigratesAndRaisesTheFloor(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := f.Admin.ExecContext(ctx, "ALTER ROLE "+f.RuntimeRole+" SUPERUSER"); err != nil {
		t.Fatal(err)
	}
	_, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 3)
	refused(t, err, "is a superuser")
	var tables int
	if err = f.Admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1`, f.Schema).Scan(&tables); err != nil || tables != 0 {
		t.Fatal("a refused run left objects", tables, err)
	}
	if _, err = f.Admin.ExecContext(ctx, "ALTER ROLE "+f.RuntimeRole+" NOSUPERUSER"); err != nil {
		t.Fatal(err)
	}
	if err = Verify(ctx, f.Runtime); err == nil {
		t.Fatal("empty schema verifies")
	}
	o, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 3)
	if err != nil || o.Floor != 3 || !o.Raised {
		t.Fatal(o, err)
	}
	if err = Verify(ctx, f.Runtime); err != nil {
		t.Fatal(err)
	}
	if err = CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	var owners int
	if err = f.Admin.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relowner<>$2::regrole`, f.Schema, f.OwnerRole).Scan(&owners); err != nil || owners != 0 {
		t.Fatal("objects not owned by the migration role", owners, err)
	}
	s, err := ReadSecurityFloor(ctx, f.Runtime)
	if err != nil || s.Floor != 3 {
		t.Fatal(s, err)
	}
}

// TestAuditTriggersIgnoreTemporaryTables: a temporary table named
// audit_events does not answer the audit triggers' link and head checks,
// because 0092 pins their search_path with pg_temp last. `shapebox db migrate`
// takes TEMPORARY away from the runtime role (SEC-91); the test grants it
// back by hand so that the pin is shown on its own.
func TestAuditTriggersIgnoreTemporaryTables(t *testing.T) {
	f, ctx := splitDatabase(t)
	if _, err := f.Owner.ExecContext(ctx, "GRANT TEMPORARY ON DATABASE "+f.Database+" TO "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	conn, err := f.Runtime.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	zero, hash, fake, next := strings.Repeat("00", 32), strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	insert := `INSERT INTO ` + f.Schema + `.audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,prev_hash,row_hash) VALUES($1,md5(random()::text),1,clock_timestamp(),'system','test','none','','\x'::bytea,false,'node.revoke','succeeded','','','node','n','','','{}',decode($2,'hex'),decode($3,'hex'))`
	if _, err = conn.ExecContext(ctx, insert, 1, zero, hash); err != nil {
		t.Fatal(err)
	}
	// Without the pin, this temporary table is searched first by the
	// triggers: seq 100 exists there and nothing later does.
	if _, err = conn.ExecContext(ctx, `CREATE TEMP TABLE audit_events(seq bigint, row_hash bytea)`); err != nil {
		t.Fatal("the runtime role may create temporary tables once granted TEMPORARY", err)
	}
	if _, err = conn.ExecContext(ctx, `INSERT INTO pg_temp.audit_events VALUES (100, decode($1,'hex'))`, fake); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, `UPDATE `+f.Schema+`.audit_chain_head SET seq=100,row_hash=decode($1,'hex')`, fake); sqlState(err) != "23514" {
		t.Fatal("head moved to a row only a temporary table holds", err)
	}
	if _, err = conn.ExecContext(ctx, insert, 101, fake, next); sqlState(err) != "23514" {
		t.Fatal("event linked to a row only a temporary table holds", err)
	}
	var seq, rows int64
	if err = f.Admin.QueryRowContext(ctx, `SELECT (SELECT seq FROM `+f.Schema+`.audit_chain_head),(SELECT count(*) FROM `+f.Schema+`.audit_events)`).Scan(&seq, &rows); err != nil || seq != 0 || rows != 1 {
		t.Fatal("head or rows changed", seq, rows, err)
	}
	var config string
	if err = f.Admin.QueryRowContext(ctx, `SELECT array_to_string(proconfig,';') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 AND p.proname='check_audit_chain_head'`, f.Schema).Scan(&config); err != nil || config != "search_path="+f.Schema+", pg_temp" {
		t.Fatalf("check_audit_chain_head config %q: %v", config, err)
	}
}

// A v98 role split still passes the privilege check. Verify reports that
// the migration is pending. Once applied, a missing table or a view in its
// place must refuse both startup and grant reconciliation.
func TestRuntimeRoleUpgradeHistoryDrift(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if err := applyWith(ctx, f.Owner, migrationPlan()[:98], func(ctx context.Context, tx *sql.Tx) error {
		return grantRuntime(ctx, tx, f.RuntimeRole)
	}); err != nil {
		t.Fatal(err)
	}
	if err := CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal("schema 98", err)
	}
	if err := Verify(ctx, f.Runtime); !errors.Is(err, ErrMissingVersion) {
		t.Fatal("expected pending migration", err)
	}
	if _, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node_upgrade_heads", "node_service_upgrades", "node_upgrade_outcomes"} {
		run := func(stmt string) {
			t.Helper()
			if _, err := f.Owner.ExecContext(ctx, stmt); err != nil {
				t.Fatal(stmt, err)
			}
		}
		check := func(reason string) {
			t.Helper()
			refused(t, CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole), reason)
			_, err := ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
			refused(t, err, reason)
		}
		run("ALTER TABLE " + name + " RENAME TO displaced")
		check("upgrade table " + name + " is missing")
		run("CREATE VIEW " + name + " AS SELECT * FROM displaced")
		check("upgrade relation " + name + " is not an ordinary table")
		run("DROP VIEW " + name)
		run("ALTER TABLE displaced RENAME TO " + name)
		if err := CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
			t.Fatal("restored", name, err)
		}
	}
}
