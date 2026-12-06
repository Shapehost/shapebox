package cprecovery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Managed-role restore (OPS-09, OPS-18). No restore step needs a superuser
// (docs/reports/ops-09-nonsuperuser-restore-2026-11-27.md): the archive
// holds one schema's tables, data, plpgsql functions, ordinary triggers,
// constraints, indexes and views, and nothing database-level (no extension,
// event trigger, large object, ACL or session_replication_role).
// --no-owner makes the restoring role the owner of every object. What the
// role does need is checked here before anything is written, and a missing
// privilege is a typed refusal that names it.

// PrivilegeError is the typed refusal for a PostgreSQL role that lacks a
// privilege a restore or restore check needs. It wraps ErrRefused and is
// returned before the command writes anything to the server. Grant is the
// statement an administrator runs to give the documented managed role what
// it is missing.
type PrivilegeError struct {
	Stage string
	// Role is the session role (current_user) of the database URL.
	Role string
	// Privilege is "CREATE", "OWNER", "USAGE" or "CREATEDB".
	Privilege string
	// Object is what the privilege is on, such as `database "cp"`,
	// `schema "public"`, `language plpgsql` or "role".
	Object string
	// Needed says which restore step requires it.
	Needed string
	Grant  string
}

func (e *PrivilegeError) Unwrap() error { return ErrRefused }

func (e *PrivilegeError) Error() string {
	return fmt.Sprintf("%v: %s: role %s lacks %s on %s, which %s; as an administrator run: %s",
		ErrRefused, e.Stage, e.Role, e.Privilege, e.Object, e.Needed, e.Grant)
}

func ident(s string) string { return pgx.Identifier{s}.Sanitize() }

// restorePrivileges checks, on the connection the restore will use, every
// privilege the archive's statements need on the target database. A
// superuser holds all of them, so a superuser restore is unaffected.
func restorePrivileges(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, stage, schema string) error {
	var role, database string
	var createDB, ownsPublic, publicIsDatabaseOwner bool
	var plpgsql sql.NullBool
	if err := q.QueryRowContext(ctx, `SELECT current_user,current_database(),
 has_database_privilege(current_database(),'CREATE'),
 coalesce((SELECT pg_has_role(current_user,nspowner,'USAGE') FROM pg_namespace WHERE nspname='public'),false),
 coalesce((SELECT r.rolname='pg_database_owner' FROM pg_namespace n JOIN pg_roles r ON r.oid=n.nspowner WHERE n.nspname='public'),false),
 (SELECT has_language_privilege(oid,'USAGE') FROM pg_language WHERE lanname='plpgsql')`).Scan(&role, &database, &createDB, &ownsPublic, &publicIsDatabaseOwner, &plpgsql); err != nil {
		return refuse(stage, "target database privileges unavailable")
	}
	owner := "ALTER DATABASE " + ident(database) + " OWNER TO " + ident(role)
	switch {
	case schema != "public" && !createDB:
		return &PrivilegeError{stage, ident(role), "CREATE", "database " + ident(database), "CREATE SCHEMA " + ident(schema) + " needs", owner}
	case schema == "public" && !ownsPublic:
		grant := owner
		if !publicIsDatabaseOwner {
			grant = "ALTER SCHEMA public OWNER TO " + ident(role)
		}
		return &PrivilegeError{stage, ident(role), "OWNER", `schema "public"`, "the restored tables and COMMENT ON SCHEMA public need", grant}
	case !plpgsql.Valid:
		return &PrivilegeError{stage, ident(role), "USAGE", "language plpgsql", "the restored functions and triggers need (it is not installed)", "CREATE EXTENSION plpgsql"}
	case !plpgsql.Bool:
		return &PrivilegeError{stage, ident(role), "USAGE", "language plpgsql", "the restored functions and triggers need", "GRANT USAGE ON LANGUAGE plpgsql TO " + ident(role)}
	}
	return nil
}

// createDatabasePrivilege checks the restore check's one server privilege
// before it creates its scratch database.
func createDatabasePrivilege(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, stage string) error {
	var role string
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT current_user,rolsuper OR rolcreatedb FROM pg_roles WHERE rolname=current_user`).Scan(&role, &ok); err != nil {
		return refuse(stage, "scratch role attributes unavailable")
	}
	if !ok {
		return &PrivilegeError{stage, ident(role), "CREATEDB", "role", "the scratch database of the restore check needs", "ALTER ROLE " + ident(role) + " CREATEDB"}
	}
	return nil
}

// publicSchemaEntry is pg_restore --list's line for pg_dump's
// "CREATE SCHEMA public", written when the dumped schema is public.
var publicSchemaEntry = regexp.MustCompile(`^[0-9]+; [0-9]+ [0-9]+ SCHEMA - public [^ ]+$`)

// filterPublicSchema comments out the one SCHEMA public entry of a table of
// contents. Every database already has a public schema, and the restore
// requires it empty and owned by the restoring role, so "CREATE SCHEMA
// public" is the one statement that cannot apply (it fails for every role,
// superuser included); every other entry, its COMMENT included, is kept.
// No entry means there is nothing to skip; more than one is refused.
func filterPublicSchema(list string) (string, bool, error) {
	lines := strings.Split(list, "\n")
	found := 0
	for i, l := range lines {
		if publicSchemaEntry.MatchString(l) {
			lines[i] = ";" + l
			found++
		}
	}
	switch found {
	case 0:
		return list, false, nil
	case 1:
		return strings.Join(lines, "\n"), true, nil
	}
	return "", false, errors.New("archive table of contents has more than one public schema entry")
}

// restoreList prepares pg_restore's --use-list for a public-schema backup and
// returns its path and a cleanup. A named-schema backup needs none: the path
// is empty and the restore invocation is unchanged.
func restoreList(ctx context.Context, t tools, v VerifiedBackup) (string, func(), error) {
	none := func() {}
	if v.Manifest.Source.Schema != "public" {
		return "", none, nil
	}
	dir, err := os.MkdirTemp("", "agents-cloud-restore-list-")
	if err != nil {
		return "", none, errors.New("restore list directory unavailable")
	}
	cleanup := func() { os.RemoveAll(dir) }
	// pg_restore writes the table of contents to a file, never through
	// runTool's bounded stdout: a truncated list would be a valid --use-list
	// that silently omits every entry after the cut.
	full := filepath.Join(dir, "toc.full")
	if _, _, err = runTool(ctx, t.restore, []string{"--list", "--file=" + full, filepath.Join(v.Dir, dumpFile)}, nil, time.Minute); err != nil {
		cleanup()
		return "", none, errors.New("backup archive table of contents unavailable")
	}
	out, err := os.ReadFile(full)
	if err != nil {
		cleanup()
		return "", none, errors.New("backup archive table of contents unavailable")
	}
	list, skip, err := filterPublicSchema(string(out))
	if err != nil || !skip {
		cleanup()
		return "", none, err
	}
	path := filepath.Join(dir, "toc.list")
	if err = os.WriteFile(path, []byte(list), 0o600); err != nil {
		cleanup()
		return "", none, errors.New("restore list unavailable")
	}
	return path, cleanup, nil
}
