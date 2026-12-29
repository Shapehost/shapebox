package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Database role split (SEC-07 slice S2, design question Q12, owner decision
// K8 of 2026-12-05; docs/design/audit-log.md §3.5, migration 0092).
//
// The owner (migration) role owns the schema's tables, triggers and
// functions and applies the migrations. The control plane logs in as a
// separate runtime role. ApplyForRuntime runs the migrations as the owner
// and then, in the same transaction, reconciles the runtime role's
// privileges. CheckRuntimeRole runs as the runtime role at control-plane
// start and refuses a role that could change or remove audit records.

// ErrRuntimeRole is the refusal of a runtime role that is unsafe or lacks a
// privilege, or of an owner that cannot grant it. Its message names roles,
// tables and privileges only, never a credential.
var ErrRuntimeRole = errors.New("database runtime role refused")

// RuntimeRoleError wraps ErrRuntimeRole with the reason.
type RuntimeRoleError struct{ Reason string }

func (e *RuntimeRoleError) Error() string { return ErrRuntimeRole.Error() + ": " + e.Reason }
func (e *RuntimeRoleError) Unwrap() error { return ErrRuntimeRole }

func refuseRole(format string, args ...any) error {
	return &RuntimeRoleError{Reason: fmt.Sprintf(format, args...)}
}

// RuntimeRoleName is the accepted spelling of a runtime role name: an
// unquoted lower-case PostgreSQL identifier, so that it is never quoted
// differently by the operator's CREATE ROLE and by the grants below.
var RuntimeRoleName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// AuditRuntimePrivileges are the only privileges the runtime role holds on
// each audit table. A table whose name starts with "audit_" and is not
// listed here is refused until a later slice lists it (for example
// audit_checkpoints, design §3.1, which the runtime role will append to).
var AuditRuntimePrivileges = map[string][]string{
	"audit_events":     {"SELECT", "INSERT"},
	"audit_chain_head": {"SELECT", "UPDATE"},
}

// readOnlyRuntimeTables are tables the runtime role reads but never writes:
// the migration ledger, and the release security floor, which `shapebox db
// migrate` raises in the migration transaction.
var readOnlyRuntimeTables = map[string]bool{"schema_migrations": true, "release_security_floor": true}

// Keep the migration that introduced each history table with its grants.
// CheckRuntimeRole can run while newer history tables are still pending.
var historyTables = []struct {
	version    int
	kind       string
	privileges map[string][]string
}{
	// Only the installation head and outcome evidence can advance.
	{99, "upgrade", map[string][]string{
		"node_service_upgrades": {"SELECT", "INSERT"},
		"node_upgrade_heads":    {"SELECT", "INSERT", "UPDATE"},
		"node_upgrade_outcomes": {"SELECT", "INSERT", "UPDATE"},
	}},
	{104, "preview", map[string][]string{
		"preview_customer_sites":        {"SELECT", "INSERT"},
		"preview_customer_reservations": {"SELECT", "INSERT"},
	}},
	{105, "preview", map[string][]string{
		"preview_customer_challenges": {"SELECT", "INSERT"},
		"preview_customer_proofs":     {"SELECT", "INSERT"},
	}},
	{107, "preview", map[string][]string{
		"preview_customer_withdrawals": {"SELECT", "INSERT"},
	}},
	{112, "restore attempts", map[string][]string{
		"publication_restore_attempts": {"SELECT", "INSERT"},
	}},
}

func historyRuntimePrivileges(name string) []string {
	for _, group := range historyTables {
		if p, ok := group.privileges[name]; ok {
			return p
		}
	}
	return nil
}

// ordinaryRuntimePrivileges are what the runtime role holds on every other
// table and view: the DML the control plane uses. Never TRUNCATE,
// REFERENCES or TRIGGER.
var ordinaryRuntimePrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE"}

// serverFileRoles give a role file and program access as the database
// server's OS account (design §3.1).
var serverFileRoles = []string{"pg_read_server_files", "pg_write_server_files", "pg_execute_server_program"}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func isAuditTable(name string) bool { return strings.HasPrefix(name, "audit_") }

func runtimePrivileges(name string) []string {
	if p, ok := AuditRuntimePrivileges[name]; ok {
		return p
	}
	if p := historyRuntimePrivileges(name); p != nil {
		return p
	}
	if readOnlyRuntimeTables[name] {
		return []string{"SELECT"}
	}
	return ordinaryRuntimePrivileges
}

// tablePrivileges are the table privileges CheckRuntimeRole reads, and
// columnPrivilegeOrder those PostgreSQL can also grant per column.
var (
	tablePrivileges      = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
	columnPrivilegeOrder = []string{"SELECT", "INSERT", "UPDATE", "REFERENCES"}
)

// ApplyForRuntime is ApplyAndObserveSecurityFloor run as the owner role,
// followed in the same transaction and under the same advisory lock by the
// reconciliation of runtimeRole's privileges. Every grant and revoke is
// idempotent: a second run on a current schema changes nothing, and a run
// after a restore (which carries no grants) or after a hand-made grant puts
// back exactly the privileges listed above.
func ApplyForRuntime(ctx context.Context, owner *sql.DB, runtimeRole string, epoch int) (SecurityFloorObservation, error) {
	if !RuntimeRoleName.MatchString(runtimeRole) {
		return SecurityFloorObservation{}, refuseRole("runtime role name must be a lower-case unquoted identifier")
	}
	if epoch < 0 || epoch > MaxSecurityEpoch {
		return SecurityFloorObservation{}, errors.New("security epoch out of range")
	}
	var o SecurityFloorObservation
	err := applyWith(ctx, owner, migrationPlan(), func(ctx context.Context, tx *sql.Tx) error {
		var e error
		if o, e = observeSecurityFloor(ctx, tx, epoch); e != nil {
			return e
		}
		return grantRuntime(ctx, tx, runtimeRole)
	})
	if err != nil {
		return SecurityFloorObservation{}, err
	}
	return o, nil
}

type relation struct {
	name, kind  string
	ownerUsable bool // the owner role may grant on it (member of its owner)
	runtimeOwns bool // the runtime role is a member of its owner
}

func grantRuntime(ctx context.Context, tx *sql.Tx, role string) error {
	var schema, owner string
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT current_schema(),current_user,EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1::name)`, role).Scan(&schema, &owner, &exists); err != nil {
		return err
	}
	if !exists {
		return refuseRole("runtime role %s does not exist", role)
	}
	if role == owner {
		return refuseRole("runtime role %s is the migration role; the control plane must log in as a separate role", role)
	}
	if err := roleAttributes(ctx, tx, role); err != nil {
		return err
	}
	var schemaOwned, schemaUsable bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_has_role($1::name,nspowner,'MEMBER'),pg_has_role(current_user,nspowner,'USAGE') FROM pg_namespace WHERE nspname=$2::name`, role, schema).Scan(&schemaOwned, &schemaUsable); err != nil {
		return err
	}
	if schemaOwned {
		return refuseRole("runtime role %s is a member of the owner of schema %s", role, schema)
	}
	if !schemaUsable {
		return refuseRole("migration role %s does not own schema %s", owner, schema)
	}
	rels, err := schemaRelations(ctx, tx, role, schema)
	if err != nil {
		return err
	}
	if err = checkRelations(ctx, tx, role, schema, rels); err != nil {
		return err
	}
	for _, r := range rels {
		if !r.ownerUsable {
			return refuseRole("migration role %s does not own %s", owner, r.name)
		}
	}
	// What CheckRuntimeRole refuses through PUBLIC is revoked from PUBLIC
	// too, so that a refused start is always fixed by the next migrate.
	grantee := quoteIdent(role)
	var database string
	if err = tx.QueryRowContext(ctx, `SELECT current_database()`).Scan(&database); err != nil {
		return err
	}
	stmts := []string{
		// SEC-91: no temporary table may stand in for an audit table. Only
		// the database owner (or a holder of the grant option) can revoke
		// what CREATE DATABASE gave PUBLIC; checkTemporary below refuses
		// the run if the revoke did not take.
		"REVOKE TEMPORARY ON DATABASE " + quoteIdent(database) + " FROM PUBLIC",
		"REVOKE TEMPORARY ON DATABASE " + quoteIdent(database) + " FROM " + grantee,
		"REVOKE CREATE ON SCHEMA " + quoteIdent(schema) + " FROM PUBLIC",
		"REVOKE CREATE ON SCHEMA " + quoteIdent(schema) + " FROM " + grantee,
		"GRANT USAGE ON SCHEMA " + quoteIdent(schema) + " TO " + grantee,
	}
	for _, r := range rels {
		target := quoteIdent(schema) + "." + quoteIdent(r.name)
		if r.kind == "S" {
			stmts = append(stmts, "REVOKE UPDATE ON SEQUENCE "+target+" FROM PUBLIC", "REVOKE ALL ON SEQUENCE "+target+" FROM "+grantee, "GRANT USAGE, SELECT ON SEQUENCE "+target+" TO "+grantee)
			continue
		}
		public := "REVOKE TRUNCATE, REFERENCES, TRIGGER ON TABLE " + target + " FROM PUBLIC"
		if _, audit := AuditRuntimePrivileges[r.name]; audit || readOnlyRuntimeTables[r.name] || historyRuntimePrivileges(r.name) != nil {
			public = "REVOKE ALL ON TABLE " + target + " FROM PUBLIC"
		}
		// REVOKE ALL on a table also revokes every column privilege of it.
		stmts = append(stmts, public, "REVOKE ALL ON TABLE "+target+" FROM "+grantee, "GRANT "+strings.Join(runtimePrivileges(r.name), ", ")+" ON TABLE "+target+" TO "+grantee)
	}
	for _, s := range stmts {
		if _, err = tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return checkTemporary(ctx, tx, role)
}

// checkTemporary refuses a runtime role that can create a temporary table,
// itself or through any role it may SET ROLE to (SEC-91). Such a table, in
// the session's own pg_temp schema, is searched before the real schema for
// every unqualified name of the session, so through SQL injection it could
// take the control plane's later writes on that pooled connection. The
// audit writer names its tables qualified and the audit triggers have a
// pinned search_path, so this is defence in depth: with no TEMPORARY no
// session of the control plane can hold any temporary object at all.
func checkTemporary(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, role string) error {
	var reach string
	switch err := q.QueryRowContext(ctx, `SELECT r.rolname FROM pg_roles r WHERE pg_has_role($1::name,r.oid,'MEMBER') AND has_database_privilege(r.oid,current_database(),'TEMPORARY') ORDER BY r.rolname<>$1::name, r.rolname COLLATE "C" LIMIT 1`, role).Scan(&reach); {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	case reach == role:
		return refuseRole("runtime role %s may create temporary tables (TEMPORARY on the database, held directly or through PUBLIC); run shapebox db migrate as the database owner", role)
	default:
		return refuseRole("runtime role %s is a member of %s, which may create temporary tables (TEMPORARY on the database)", role, reach)
	}
}

// roleAttributes refuses a runtime role that is a superuser, can create
// roles (and so grant itself the owner), may read or write server files or
// run programs, or may switch triggers off with session_replication_role.
func roleAttributes(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, role string) error {
	var super, createRole bool
	if err := q.QueryRowContext(ctx, `SELECT rolsuper,rolcreaterole FROM pg_roles WHERE rolname=$1::name`, role).Scan(&super, &createRole); err != nil {
		return err
	}
	if super {
		return refuseRole("runtime role %s is a superuser", role)
	}
	if createRole {
		return refuseRole("runtime role %s has CREATEROLE", role)
	}
	// SET ROLE reaches every role the runtime role is a member of, even
	// WITH INHERIT FALSE: such a role must not be a superuser either.
	var reach string
	switch err := q.QueryRowContext(ctx, `SELECT r.rolname FROM pg_roles r WHERE r.rolname<>$1::name AND (r.rolsuper OR r.rolcreaterole) AND pg_has_role($1::name,r.oid,'MEMBER') ORDER BY r.rolname COLLATE "C" LIMIT 1`, role).Scan(&reach); {
	case err == nil:
		return refuseRole("runtime role %s is a member of %s, a superuser or CREATEROLE role", role, reach)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	// The database owner may create schemas and temporary tables and grant
	// itself anything on the database: name that before its privileges.
	var databaseOwned bool
	if err := q.QueryRowContext(ctx, `SELECT pg_has_role($1::name,datdba,'MEMBER') FROM pg_database WHERE datname=current_database()`, role).Scan(&databaseOwned); err != nil {
		return err
	}
	if databaseOwned {
		return refuseRole("runtime role %s is a member of the owner of the database", role)
	}
	// CREATE on the database lets the role add a schema, for example one
	// named after itself that "$user" in a search_path selects first.
	var createDB bool
	if err := q.QueryRowContext(ctx, `SELECT has_database_privilege($1::name,current_database(),'CREATE')`, role).Scan(&createDB); err != nil {
		return err
	}
	if createDB {
		return refuseRole("runtime role %s has CREATE on the database", role)
	}
	for _, r := range serverFileRoles {
		var member bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$2::name) AND pg_has_role($1::name,$2::name,'MEMBER')`, role, r).Scan(&member); err != nil {
			return err
		}
		if member {
			return refuseRole("runtime role %s is a member of %s", role, r)
		}
	}
	var version int
	if err := q.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		return err
	}
	if version >= 150000 {
		var set bool
		if err := q.QueryRowContext(ctx, `SELECT has_parameter_privilege($1::name,'session_replication_role','SET')`, role).Scan(&set); err != nil {
			return err
		}
		if set {
			return refuseRole("runtime role %s may set session_replication_role, which disables triggers", role)
		}
	}
	return nil
}

func schemaRelations(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, role, schema string) ([]relation, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.relname,c.relkind::text,pg_has_role(current_user,c.relowner,'USAGE'),pg_has_role($1::name,c.relowner,'MEMBER') FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$2::name AND c.relkind IN ('r','p','v','m','f','S') ORDER BY c.relname COLLATE "C"`, role, schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []relation
	for rows.Next() {
		var r relation
		if err = rows.Scan(&r.name, &r.kind, &r.ownerUsable, &r.runtimeOwns); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// checkRelations refuses what grants cannot fix: a runtime role that is a
// member of an owner, an audit table without listed privileges, a view or
// materialized view over an audit table (DML through a view runs with the
// view owner's privileges), and a SECURITY DEFINER function, which runs as
// its owner whoever calls it.
func checkRelations(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, role, schema string, rels []relation) error {
	relations := make(map[string]string)
	hasLedger := false
	for _, r := range rels {
		if r.runtimeOwns {
			return refuseRole("runtime role %s is a member of the owner of %s", role, r.name)
		}
		if r.name == "schema_migrations" && r.kind == "r" {
			hasLedger = true
		}
		relations[r.name] = r.kind
		if isAuditTable(r.name) {
			if _, ok := AuditRuntimePrivileges[r.name]; !ok || r.kind != "r" {
				return refuseRole("audit relation %s has no runtime privileges defined", r.name)
			}
		}
	}
	// CheckRuntimeRole runs before Verify, including on an older installation.
	// Only require each group of history tables once its migration has
	// applied. Never reconcile grants on partial or substituted history.
	for _, group := range historyTables {
		var missing string
		for name := range group.privileges {
			kind, found := relations[name]
			if !found {
				missing = name
			} else if kind != "r" {
				return refuseRole("%s relation %s is not an ordinary table in schema %s", group.kind, name, schema)
			}
		}
		if hasLedger && missing != "" {
			var applied bool
			if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+quoteIdent(schema)+`.schema_migrations WHERE version=$1)`, group.version).Scan(&applied); err != nil {
				return err
			}
			if applied {
				return refuseRole("%s table %s is missing from schema %s after migration %04d", group.kind, missing, schema, group.version)
			}
		}
	}
	var view string
	err := q.QueryRowContext(ctx, `SELECT v.relname FROM pg_rewrite w JOIN pg_class v ON v.oid=w.ev_class JOIN pg_namespace n ON n.oid=v.relnamespace JOIN pg_depend d ON d.classid='pg_rewrite'::regclass AND d.objid=w.oid AND d.refclassid='pg_class'::regclass JOIN pg_class t ON t.oid=d.refobjid WHERE n.nspname=$1::name AND v.relkind IN ('v','m') AND t.oid<>v.oid AND starts_with(t.relname,'audit_') ORDER BY v.relname COLLATE "C" LIMIT 1`, schema).Scan(&view)
	switch {
	case err == nil:
		return refuseRole("view %s reads an audit table", view)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	// A function the runtime role owns, for example a trigger function,
	// could be replaced by it.
	var owned string
	err = q.QueryRowContext(ctx, `SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1::name AND pg_has_role($2::name,p.proowner,'MEMBER') ORDER BY p.proname COLLATE "C" LIMIT 1`, schema, role).Scan(&owned)
	switch {
	case err == nil:
		return refuseRole("runtime role %s is a member of the owner of function %s", role, owned)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	// The audit trigger functions name audit_events unqualified. Without a
	// pinned search_path ending in pg_temp (migration 0092), a temporary
	// table of the same name, which any role with TEMP on the database can
	// create, would be searched first and answer the trigger's checks.
	var unpinned string
	err = q.QueryRowContext(ctx, `SELECT p.proname FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_proc p ON p.oid=g.tgfoid WHERE n.nspname=$1::name AND starts_with(c.relname,'audit_') AND NOT g.tgisinternal AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) s WHERE s LIKE 'search\_path=%, pg\_temp' AND s NOT LIKE 'search\_path=pg\_temp%' AND s NOT LIKE 'search\_path="pg\_temp%') ORDER BY p.proname COLLATE "C" LIMIT 1`, schema).Scan(&unpinned)
	switch {
	case err == nil:
		return refuseRole("audit trigger function %s has no pinned search_path; run shapebox db migrate", unpinned)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	var definer string
	err = q.QueryRowContext(ctx, `SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1::name AND p.prosecdef ORDER BY p.proname COLLATE "C" LIMIT 1`, schema).Scan(&definer)
	switch {
	case err == nil:
		return refuseRole("function %s is SECURITY DEFINER", definer)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return nil
}

// CheckRuntimeRole runs on the control plane's own connection at start, in
// a read-only transaction. It refuses unless the session role is role and
// that role cannot change or remove audit records: it is not a superuser,
// cannot create roles or temporary tables (SEC-91), is no member of the owner of the schema or of any
// relation in it, holds no server-file role and cannot set
// session_replication_role; it holds exactly the audit privileges of
// AuditRuntimePrivileges (no table-level or column-level UPDATE on
// audit_events, no INSERT or DELETE on audit_chain_head, no TRUNCATE,
// REFERENCES or TRIGGER anywhere); and it holds the privileges the control
// plane needs, which `shapebox db migrate` grants.
func CheckRuntimeRole(ctx context.Context, db *sql.DB, role string) error {
	if !RuntimeRoleName.MatchString(role) {
		return refuseRole("runtime role name must be a lower-case unquoted identifier")
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current string
	var selected sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT current_user,current_schema()`).Scan(&current, &selected); err != nil {
		return err
	}
	if current != role {
		return refuseRole("database_url_file logs in as %s, not the configured runtime role %s", current, role)
	}
	// PostgreSQL leaves a schema without USAGE out of the search path.
	if !selected.Valid {
		return refuseRole("runtime role %s lacks USAGE on every schema of its search_path; run shapebox db migrate", role)
	}
	schema := selected.String
	if err = roleAttributes(ctx, tx, role); err != nil {
		return err
	}
	if err = checkTemporary(ctx, tx, role); err != nil {
		return err
	}
	var schemaOwned, usage, create bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_has_role($1::name,nspowner,'MEMBER'),has_schema_privilege($1::name,oid,'USAGE'),has_schema_privilege($1::name,oid,'CREATE') FROM pg_namespace WHERE nspname=$2::name`, role, schema).Scan(&schemaOwned, &usage, &create); err != nil {
		return err
	}
	switch {
	case schemaOwned:
		return refuseRole("runtime role %s is a member of the owner of schema %s", role, schema)
	case create:
		return refuseRole("runtime role %s has CREATE on schema %s; run shapebox db migrate to reconcile its privileges", role, schema)
	case !usage:
		return refuseRole("runtime role %s lacks USAGE on schema %s; run shapebox db migrate", role, schema)
	}
	rels, err := schemaRelations(ctx, tx, role, schema)
	if err != nil {
		return err
	}
	if err = checkRelations(ctx, tx, role, schema, rels); err != nil {
		return err
	}
	// One row per relation: the table privileges in tablePrivileges order,
	// then the column privileges of columnPrivilegeOrder, then the sequence
	// privileges USAGE and UPDATE (sequences only).
	rows, err := tx.QueryContext(ctx, `SELECT c.relname,c.relkind::text,
 has_table_privilege($1::name,c.oid,'SELECT'),has_table_privilege($1::name,c.oid,'INSERT'),has_table_privilege($1::name,c.oid,'UPDATE'),has_table_privilege($1::name,c.oid,'DELETE'),
 has_table_privilege($1::name,c.oid,'TRUNCATE'),has_table_privilege($1::name,c.oid,'REFERENCES'),has_table_privilege($1::name,c.oid,'TRIGGER'),
 CASE WHEN c.relkind='S' THEN false ELSE has_any_column_privilege($1::name,c.oid,'SELECT') END,
 CASE WHEN c.relkind='S' THEN false ELSE has_any_column_privilege($1::name,c.oid,'INSERT') END,
 CASE WHEN c.relkind='S' THEN false ELSE has_any_column_privilege($1::name,c.oid,'UPDATE') END,
 CASE WHEN c.relkind='S' THEN false ELSE has_any_column_privilege($1::name,c.oid,'REFERENCES') END,
 CASE WHEN c.relkind='S' THEN has_sequence_privilege($1::name,c.oid,'USAGE') ELSE false END,
 CASE WHEN c.relkind='S' THEN has_sequence_privilege($1::name,c.oid,'UPDATE') ELSE false END
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$2::name AND c.relkind IN ('r','p','v','m','f','S') ORDER BY c.relname COLLATE "C"`, role, schema)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var missing []string
	for rows.Next() {
		var name, kind string
		var table [7]bool
		var column [4]bool
		var seqUsage, seqUpdate bool
		if err = rows.Scan(&name, &kind, &table[0], &table[1], &table[2], &table[3], &table[4], &table[5], &table[6], &column[0], &column[1], &column[2], &column[3], &seqUsage, &seqUpdate); err != nil {
			return err
		}
		if kind == "S" {
			if seqUpdate {
				return refuseRole("runtime role %s has UPDATE on sequence %s; run shapebox db migrate to reconcile its privileges", role, name)
			}
			if !seqUsage {
				missing = append(missing, name+" USAGE")
			}
			continue
		}
		seen[name] = true
		wanted := map[string]bool{}
		for _, p := range runtimePrivileges(name) {
			wanted[p] = true
		}
		for i, p := range tablePrivileges {
			held := table[i]
			for j, c := range columnPrivilegeOrder {
				if c == p {
					held = held || column[j]
				}
			}
			switch {
			case wanted[p] && !table[i]:
				missing = append(missing, name+" "+p)
			case !wanted[p] && held:
				return refuseRole("runtime role %s holds %s on %s; run shapebox db migrate to reconcile its privileges", role, p, name)
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for name := range AuditRuntimePrivileges {
		if !seen[name] {
			return refuseRole("audit table %s is missing from schema %s; run shapebox db migrate", name, schema)
		}
	}
	if len(missing) != 0 {
		sort.Strings(missing)
		if len(missing) > 5 {
			missing = append(missing[:5], fmt.Sprintf("and %d more", len(missing)-5))
		}
		return refuseRole("runtime role %s lacks privileges (%s); run shapebox db migrate", role, strings.Join(missing, ", "))
	}
	return tx.Commit()
}
