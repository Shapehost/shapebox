//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"database/sql"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var upgradeProcessSchema = regexp.MustCompile(`^machines_test_[0-9a-f]{24}$`)

// Require an explicit disposable target before parsing any connection
// defaults. A local fixture may supply its password separately. Never
// forward that password to a named host, even in the CI service network.
func upgradeProcessURL(raw, schema string, github bool) string {
	u, err := url.Parse(raw)
	if err != nil || !upgradeProcessSchema.MatchString(schema) ||
		(u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User.Username() == "" ||
		u.EscapedPath() != "/shapebox_test" || u.RawQuery != "sslmode=disable" || strings.Contains(raw, "#") ||
		os.Getenv("PGSERVICE") != "" || os.Getenv("PGOPTIONS") != "" {
		return ""
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || u.Host != net.JoinHostPort(u.Hostname(), strconv.FormatUint(port, 10)) {
		return ""
	}
	password, inline := u.User.Password()
	switch u.Hostname() {
	case "127.0.0.1", "::1":
		if !inline {
			password = os.Getenv("PGPASSWORD")
		}
	case "postgres":
		if !github || port != 5432 || u.User.Username() != "postgres" || !inline {
			return ""
		}
	default:
		return ""
	}
	if password == "" {
		return ""
	}
	parent, err := pgx.ParseConfig(raw)
	if err != nil || parent.Host != u.Hostname() || parent.Port != uint16(port) || parent.User != u.User.Username() ||
		parent.Database != "shapebox_test" || parent.Password != password || len(parent.Fallbacks) != 0 {
		return ""
	}
	// ConnString retains the original input even after RuntimeParams
	// changes. Encode the target explicitly for a child with no PG* env.
	u.User = url.UserPassword(parent.User, parent.Password)
	q := u.Query()
	q.Set("search_path", schema)
	q.Set("application_name", schema)
	u.RawQuery = q.Encode()
	child, err := pgx.ParseConfig(u.String())
	if err != nil || child.Host != parent.Host || child.Port != parent.Port || child.User != parent.User ||
		child.Database != parent.Database || child.Password != parent.Password || len(child.Fallbacks) != 0 ||
		child.RuntimeParams["search_path"] != schema || child.RuntimeParams["application_name"] != schema {
		return ""
	}
	return u.String()
}

// Verify the resolved table before starting a binary that runs migrations.
// The returned URL belongs only in the child fixture's private config file.
// Never report the URL, driver errors or credentials in test diagnostics.
func upgradeProcessDB(t *testing.T, db *sql.DB) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type identity struct {
		database, schema, user string
		table                  int64
	}
	read := func(pool *sql.DB) identity {
		t.Helper()
		var id identity
		err := pool.QueryRowContext(ctx, `SELECT current_database(), current_schema(), current_user, c.oid::bigint
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.oid='node_upgrade_heads'::regclass AND c.relkind='r' AND c.relpersistence='p'
 AND n.nspname=current_schema() AND n.nspname=current_setting('search_path')
 AND n.nspname=current_setting('application_name')`).Scan(&id.database, &id.schema, &id.user, &id.table)
		if err != nil || id.database != "shapebox_test" || !upgradeProcessSchema.MatchString(id.schema) || id.table <= 0 {
			t.Fatal("expected an isolated machines test schema")
		}
		return id
	}
	parent := read(db)
	dsn := upgradeProcessURL(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"), parent.schema, os.Getenv("GITHUB_ACTIONS") == "true")
	if dsn == "" {
		t.Fatal("invalid control-plane fixture database target")
	}
	child, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("cannot open control-plane fixture database")
	}
	defer child.Close()
	if read(child) != parent {
		t.Fatal("control-plane database differs from its fixture")
	}
	return dsn
}

func TestUpgradeProcessDBGuard(t *testing.T) {
	const local = "postgres://test@127.0.0.1:5444/shapebox_test?sslmode=disable"
	const service = "postgres://postgres:fixture@postgres:5432/shapebox_test?sslmode=disable"
	schema := "machines_test_" + strings.Repeat("a", 24)
	t.Setenv("PGSERVICE", "")
	t.Setenv("PGOPTIONS", "")
	t.Setenv("PGPASSWORD", "local:/@?# +%")
	for _, raw := range []string{local, strings.Replace(local, "127.0.0.1", "[::1]", 1), service} {
		child := upgradeProcessURL(raw, schema, true)
		want := os.Getenv("PGPASSWORD")
		if raw == service {
			want = "fixture"
		}
		cfg, err := pgx.ParseConfig(child)
		if child == "" || err != nil || cfg.Password != want || cfg.RuntimeParams["search_path"] != schema ||
			cfg.RuntimeParams["application_name"] != schema {
			t.Fatal("child did not retain the explicit fixture settings")
		}
	}
	for i, raw := range []string{
		"", local + "#fragment", local + "&host=other", local + "&search_path=public", local + "&service=other",
		local + "&options=-csearch_path%3Dpublic", local + "&sslmode=disable",
		strings.Replace(local, "shapebox_test", "other", 1),
		strings.Replace(local, "test@", "", 1),
		strings.Replace(local, ":5444", "", 1),
		strings.Replace(local, ":5444", ":0", 1),
		strings.Replace(local, "127.0.0.1", "localhost", 1),
		strings.Replace(local, "127.0.0.1", "127.0.0.1:5444,other", 1),
		strings.Replace(service, ":fixture", "", 1),
		strings.Replace(service, ":5432", ":5433", 1),
	} {
		if upgradeProcessURL(raw, schema, true) != "" {
			t.Fatalf("accepted unsafe database target %d", i)
		}
	}
	for _, name := range []string{"", "public", schema + ",public", schema[:len(schema)-1], strings.ToUpper(schema)} {
		if upgradeProcessURL(local, name, false) != "" {
			t.Fatal("accepted foreign schema")
		}
	}
	if upgradeProcessURL(service, schema, false) != "" {
		t.Fatal("accepted named service outside CI")
	}
	t.Setenv("PGPASSWORD", "")
	if upgradeProcessURL(local, schema, false) != "" {
		t.Fatal("accepted implicit password source")
	}
}
