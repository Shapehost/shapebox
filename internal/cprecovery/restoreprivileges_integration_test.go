package cprecovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

// Managed-role tests (OPS-09, OPS-18). The roles are created with exactly the
// statements of the disaster-recovery and backup-schedule runbooks:
//
//	CREATE ROLE <restore> LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '…';
//	CREATE DATABASE <target> TEMPLATE template0 OWNER <restore>;
//	CREATE ROLE <verify> LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '…';

const managedRestoreRole = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
const managedVerifyRole = "LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"

func randomName(prefix string) string {
	var b [8]byte
	rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

type pgServer struct {
	t     *testing.T
	dsn   string
	admin *sql.DB
}

func (s pgServer) exec(q string) {
	s.t.Helper()
	if _, err := s.admin.ExecContext(context.Background(), q); err != nil {
		s.t.Fatal("fixture SQL failed", err) // Role creation SQL contains a password.
	}
}

// role creates a login role; it is dropped after the databases it owns.
func (s pgServer) role(attrs string) (name, password string) {
	s.t.Helper()
	name, password = randomName("ac_role_"), randomName("pw")
	s.exec("CREATE ROLE " + name + " " + attrs + " PASSWORD '" + password + "'")
	s.t.Cleanup(func() { s.admin.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+name) })
	return name, password
}

// database creates a fresh target or source database (OWNER clause optional).
func (s pgServer) database(owner string) string {
	s.t.Helper()
	name := randomName("ac_target_")
	q := "CREATE DATABASE " + name + " TEMPLATE template0"
	if owner != "" {
		q += " OWNER " + owner
	}
	s.exec(q)
	s.t.Cleanup(func() { s.admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)") })
	return name
}

// url is the server URL for one database, as role (empty: the test superuser)
// and with search_path set when schema is not empty.
func (s pgServer) url(database, role, password, schema string) string {
	u, _ := url.Parse(s.dsn)
	if role != "" {
		u.User = url.UserPassword(role, password)
	}
	u.Path = "/" + database
	q := u.Query()
	q.Del("search_path")
	if schema != "" {
		q.Set("search_path", schema)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s pgServer) open(dsn string) *sql.DB {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		s.t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	s.t.Cleanup(func() { db.Close() })
	return db
}

func testServer(t *testing.T) pgServer {
	t.Helper()
	return testServerAt(t, os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
}

func testServerAt(t *testing.T, dsn string) pgServer {
	t.Helper()
	if dsn == "" || os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN") == "" {
		t.Skip("disposable PostgreSQL and its client tools (SHAPEBOX_TEST_POSTGRES_BIN) required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	var super bool
	if err = admin.QueryRow(`SELECT rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&super); err != nil || !super {
		t.Skip("the managed-role tests compare against a superuser restore and create roles")
	}
	return pgServer{t, dsn, admin}
}

// publicSource migrates the public schema of a new database, the default
// shape of an installation whose URL sets no search_path.
func publicSource(t *testing.T, s pgServer) string {
	t.Helper()
	path, _ := publicSourceDB(t, s)
	return path
}

// publicSourceDB is publicSource that also runs setup on the migrated source
// as the superuser and returns the source database's name.
func publicSourceDB(t *testing.T, s pgServer, setup ...string) (string, string) {
	t.Helper()
	name := s.database("")
	db := s.open(s.url(name, "", "", ""))
	ctx := context.Background()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, q := range append([]string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)`,
		`INSERT INTO projects(id,name) VALUES('project','Project'),('other','Other')`,
	}, setup...) {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	dir := privateDir(t)
	inst := installation(t, dir, "https://cp.public.test")
	writeSecret(t, inst.DatabaseURLFile, []byte(s.url(name, "", "", "")+"\n"))
	raw, _ := json.Marshal(inst)
	path := filepath.Join(dir, "server.json")
	writeSecret(t, path, raw)
	return path, name
}

type restoreTarget struct {
	database, configPath string
	cfg                  config.Config
}

// newRestoreTarget writes a fresh fenced-restore target configuration whose
// database URL is dsn.
func newRestoreTarget(t *testing.T, database, dsn string) restoreTarget {
	t.Helper()
	dir := privateDir(t)
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Listen: "127.0.0.1:9443", ExternalOrigin: "https://restored.managed.test", DatabaseURLFile: filepath.Join(dir, "database-url"),
		TLSCertFile: filepath.Join(dir, "tls.crt"), TLSKeyFile: filepath.Join(dir, "tls.key"),
		NodeCACertFile: filepath.Join(keys, "node-ca.crt"), NodeCAKeyFile: filepath.Join(keys, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(keys, "execution.key"),
		RecoveryReceiptFile: filepath.Join(dir, "restore-receipt.json")}
	writeSecret(t, cfg.DatabaseURLFile, []byte(dsn+"\n"))
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "server.json")
	writeSecret(t, path, raw)
	return restoreTarget{database, path, cfg}
}

func (r restoreTarget) untouched(t *testing.T, s pgServer, schema string) {
	t.Helper()
	db := s.open(s.url(r.database, "", "", ""))
	var exists bool
	var objects int
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1),(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1)+(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1)`, schema).Scan(&exists, &objects); err != nil {
		t.Fatal(err)
	}
	if (schema != "public" && exists) || objects != 0 {
		t.Fatal("refused restore wrote to the target")
	}
	for _, p := range []string{r.cfg.RecoveryReceiptFile, r.cfg.NodeCACertFile, r.cfg.NodeCAKeyFile, r.cfg.ExecutionSigningKeyFile} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused restore wrote", filepath.Base(p))
		}
	}
}

// restoredState is the restored schema's inventory (catalog definitions,
// per-table row digests, sequences) read as the superuser.
func restoredState(t *testing.T, s pgServer, database, schema string) Inventory {
	t.Helper()
	db := s.open(s.url(database, "", "", ""))
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	inv, err := collectInventory(context.Background(), tx, schema)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func privilegeError(t *testing.T, err error, privilege string) *PrivilegeError {
	t.Helper()
	var p *PrivilegeError
	if !errors.Is(err, ErrRefused) || !errors.As(err, &p) || p.Privilege != privilege {
		t.Fatalf("want a %s PrivilegeError, got %v", privilege, err)
	}
	return p
}

// TestManagedRoleRestore restores a named-schema and a public-schema backup
// as the superuser and as the documented managed role (owner of the target
// database, no superuser or CREATEDB), requires both restored databases to
// equal each other and the backup, refuses each missing privilege with a
// typed error before any write, and runs the restore check and the
// scheduled job's restore check as a CREATEDB non-superuser.
func TestManagedRoleRestore(t *testing.T) {
	s := testServer(t)
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	ctx := context.Background()
	namedConfig, _, namedSchema := scheduleSource(t)
	sources := map[string]string{namedSchema: namedConfig, "public": publicSource(t, s)}
	backups := map[string]string{}
	root := privateDir(t)
	for schema, path := range sources {
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		backups[schema] = filepath.Join(root, randomName("backup_"))
		if _, err = Backup(ctx, BackupOptions{Config: cfg, Output: backups[schema], PostgresBin: pgBin, Timeout: 5 * time.Minute}); err != nil {
			t.Fatal("backup", schema, err)
		}
	}
	fenced := func(target restoreTarget, backup string) (Receipt, error) {
		return Restore(ctx, RestoreOptions{Backup: backup, TargetConfigPath: target.configPath, PostgresBin: pgBin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
	}

	for schema, backup := range backups {
		t.Run("restore equals the superuser restore/"+map[bool]string{true: "public", false: "named"}[schema == "public"], func(t *testing.T) {
			superDB := s.database("")
			super := newRestoreTarget(t, superDB, s.url(superDB, "", "", schema))
			if r, err := fenced(super, backup); err != nil || !r.Completed {
				t.Fatal("superuser restore", err)
			}
			role, pw := s.role(managedRestoreRole)
			managedDB := s.database(role)
			managed := newRestoreTarget(t, managedDB, s.url(managedDB, role, pw, schema))
			r, err := fenced(managed, backup)
			if err != nil || !r.Completed {
				t.Fatal("managed-role restore", err)
			}
			a, b := restoredState(t, s, superDB, schema), restoredState(t, s, managedDB, schema)
			if !reflect.DeepEqual(a.Tables, b.Tables) || !reflect.DeepEqual(a.Sequences, b.Sequences) || !bytes.Equal(a.Catalog, b.Catalog) || a.Database != b.Database {
				t.Fatal("managed-role restore differs from the superuser restore")
			}
			v, err := VerifyBackup(backup)
			if err != nil || compareInventory(v.Inventory, b) != nil {
				t.Fatal("managed-role restore differs from the backup", err)
			}
			// Every restored object belongs to the restoring role and carries
			// no grant to any other role.
			var foreign int
			if err = s.open(s.url(managedDB, "", "", "")).QueryRow(`SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND (c.relowner<>$2::regrole OR c.relacl IS NOT NULL))+(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 AND (p.proowner<>$2::regrole OR p.proacl IS NOT NULL))`, schema, role).Scan(&foreign); err != nil || foreign != 0 {
				t.Fatal("restored objects not owned by the managed role", foreign, err)
			}
			t.Logf("%s: %d tables equal, %d sequences, catalog %d bytes", schema, len(b.Tables), len(b.Sequences), len(b.Catalog))
		})
	}

	t.Run("missing privileges are refused before any write", func(t *testing.T) {
		cases := []struct {
			name, schema, privilege, grant string
			setup                          func(role, database string)
		}{
			{"named schema without CREATE on the database", namedSchema, "CREATE", "ALTER DATABASE %d OWNER TO %r", nil},
			{"public schema not owned by the role", "public", "OWNER", "ALTER DATABASE %d OWNER TO %r", func(role, database string) {
				if _, err := s.open(s.url(database, "", "", "")).Exec("GRANT CREATE ON SCHEMA public TO " + role); err != nil {
					t.Fatal(err)
				}
			}},
			{"plpgsql revoked from the database owner", namedSchema, "USAGE", "GRANT USAGE ON LANGUAGE plpgsql TO %r", func(role, database string) {
				s.exec("ALTER DATABASE " + database + " OWNER TO " + role)
				if _, err := s.open(s.url(database, "", "", "")).Exec("REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC"); err != nil {
					t.Fatal(err)
				}
			}},
		}
		for _, c := range cases {
			role, pw := s.role(managedRestoreRole)
			database := s.database("")
			if c.setup != nil {
				c.setup(role, database)
			}
			target := newRestoreTarget(t, database, s.url(database, role, pw, c.schema))
			_, err := fenced(target, backups[c.schema])
			p := privilegeError(t, err, c.privilege)
			grant := bytes.ReplaceAll(bytes.ReplaceAll([]byte(c.grant), []byte("%d"), []byte(`"`+database+`"`)), []byte("%r"), []byte(`"`+role+`"`))
			if p.Stage != "target_preflight" || p.Role != `"`+role+`"` || p.Grant != string(grant) {
				t.Fatalf("%s: %+v", c.name, *p)
			}
			target.untouched(t, s, c.schema)
		}
	})

	t.Run("scratch cleanup waits for privileged disconnect", func(t *testing.T) {
		// Model a transient backend the database owner cannot signal. Keep
		// it connected until PostgreSQL sees the owner's unforced DROP.
		fixture := s
		fixture.t = t
		role, password := fixture.role(managedVerifyRole)
		name := fixture.database(role)
		owner := fixture.open(fixture.url("postgres", role, password, ""))
		privileged := fixture.open(fixture.url(name, "", "", ""))
		step, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		var oid uint32
		var super bool
		if err := privileged.QueryRowContext(step, `SELECT d.oid, r.rolsuper
 FROM pg_database d JOIN pg_roles r ON r.rolname=current_user
 WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=$1`, role).Scan(&oid, &super); err != nil || !super {
			t.Fatal("expected privileged connection to managed database", err)
		}

		done := make(chan bool, 1)
		go func() {
			defer close(done)
			done <- dropScratch(step, owner, name, oid) == nil
		}()
		defer func() {
			cancel()
			<-done
		}()
		drop := "DROP DATABASE " + pgx.Identifier{name}.Sanitize()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-step.Done():
				t.Fatal("timed out waiting for managed DROP")
			case <-done:
				t.Fatal("scratch cleanup returned before privileged disconnect")
			case <-tick.C:
			}
			var active bool
			if err := fixture.admin.QueryRowContext(step, `SELECT EXISTS (
 SELECT 1 FROM pg_stat_activity WHERE usename=$1 AND state='active' AND query=$2)`, role, drop).Scan(&active); err != nil {
				t.Fatal("observe managed DROP", err)
			}
			if active {
				break
			}
		}
		if err := privileged.Close(); err != nil {
			t.Fatal("disconnect privileged backend", err)
		}
		if !<-done {
			t.Fatal("managed owner did not verify cleanup")
		}
		var gone bool
		if err := fixture.admin.QueryRowContext(step, `SELECT NOT EXISTS (
 SELECT 1 FROM pg_database WHERE datname=$1 OR oid=$2)`, name, oid).Scan(&gone); err != nil || !gone {
			t.Fatal("scratch name or OID still present", err)
		}
	})

	t.Run("restore check as a CREATEDB non-superuser", func(t *testing.T) {
		urlFile := func(role, pw string) string {
			f := filepath.Join(privateDir(t), "verify.url")
			writeSecret(t, f, []byte(s.url("postgres", role, pw, "")+"\n"))
			return f
		}
		before := scratchDatabases(t, s.admin)
		verify := urlFile(s.role(managedVerifyRole))
		for schema, backup := range backups {
			r, err := VerifyRestore(ctx, RestoreCheckOptions{Backup: backup, DatabaseURLFile: verify, PostgresBin: pgBin, Timeout: 5 * time.Minute})
			if err != nil || !r.Dropped || r.Tables < 70 || r.Rows < 3 {
				t.Fatal("restore check", schema, err, r)
			}
		}
		_, err := VerifyRestore(ctx, RestoreCheckOptions{Backup: backups[namedSchema], DatabaseURLFile: urlFile(s.role(managedRestoreRole)), PostgresBin: pgBin, Timeout: 5 * time.Minute})
		if p := privilegeError(t, err, "CREATEDB"); p.Stage != "restore_check" || p.Grant != "ALTER ROLE "+p.Role+" CREATEDB" {
			t.Fatalf("%+v", *p)
		}
		if scratchDatabases(t, s.admin) != before {
			t.Fatal("scratch database left behind or created by a refused check")
		}

		// The scheduled job with the managed verify role.
		sc := ScheduleConfig{Version: 1, ServerConfig: namedConfig, BackupRoot: privateDir(t), PostgresBin: pgBin, VerifyDatabaseURLFile: verify,
			Timeout: "10m", Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
		var log bytes.Buffer
		st, err := ScheduleRun{Config: sc, Log: &log}.Run(ctx)
		if err != nil || !st.Success || st.RestoreCheck == nil || !st.RestoreCheck.Dropped || st.RestoreCheck.Tables < 70 {
			t.Fatalf("scheduled run with the managed verify role: %v %+v\n%s", err, st, log.String())
		}
		if scratchDatabases(t, s.admin) != before {
			t.Fatal("scheduled run left a scratch database")
		}
	})
}
