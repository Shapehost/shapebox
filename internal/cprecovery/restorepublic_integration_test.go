package cprecovery

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

// TestManagedRolePublicSchemaVariants (OPS-38, OPS-09 review): a public
// source whose schema has a non-default owner, a custom comment, a narrowed
// ACL and a table whose name looks like a table-of-contents line restores as
// the superuser and as the managed role to the source's exact inventory;
// only the one SCHEMA public entry is skipped. Each privilege refusal's
// grant, run as printed, is enough for the retried restore to succeed.
func TestManagedRolePublicSchemaVariants(t *testing.T) {
	s := testServer(t)
	pgBin := os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN")
	ctx := context.Background()
	tmp := privateDir(t)
	t.Setenv("TMPDIR", tmp)
	other, _ := s.role("NOLOGIN")
	sourcePath, sourceDB := publicSourceDB(t, s,
		`CREATE TABLE "evil
3699; 2615 2200 SCHEMA - public postgres"(x int)`,
		`INSERT INTO "evil
3699; 2615 2200 SCHEMA - public postgres" VALUES (1),(2)`,
		`COMMENT ON SCHEMA public IS 'custom ''comment'' ; SCHEMA - public x'`,
		`REVOKE ALL ON SCHEMA public FROM PUBLIC`,
		`GRANT USAGE ON SCHEMA public TO `+other,
		`ALTER SCHEMA public OWNER TO `+other,
	)
	cfg, err := config.Load(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(privateDir(t), "backup")
	if _, err = Backup(ctx, BackupOptions{Config: cfg, Output: backup, PostgresBin: pgBin, Timeout: 5 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	source := restoredState(t, s, sourceDB, "public")

	// The table of contents: one SCHEMA public entry, a COMMENT and an ACL
	// entry for it, and the evil table on one sanitized line.
	out, _, err := runTool(ctx, filepath.Join(pgBin, "pg_restore"), []string{"--list", filepath.Join(backup, dumpFile)}, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var schemaLines, commentLines, aclLines int
	for _, l := range strings.Split(string(out), "\n") {
		switch {
		case publicSchemaEntry.MatchString(l):
			schemaLines++
		case strings.Contains(l, " COMMENT - SCHEMA public "):
			commentLines++
		case strings.Contains(l, " ACL - SCHEMA public "):
			aclLines++
		}
	}
	if schemaLines != 1 || commentLines != 1 || aclLines != 1 {
		t.Fatalf("table of contents: schema %d comment %d acl %d\n%s", schemaLines, commentLines, aclLines, out)
	}
	filtered, skip, err := filterPublicSchema(string(out))
	if err != nil || !skip {
		t.Fatal(skip, err)
	}
	a, b := strings.Split(string(out), "\n"), strings.Split(filtered, "\n")
	changed := 0
	for i := range a {
		if a[i] != b[i] {
			changed++
			if b[i] != ";"+a[i] || !publicSchemaEntry.MatchString(a[i]) {
				t.Fatalf("changed line %q -> %q", a[i], b[i])
			}
		}
	}
	if changed != 1 {
		t.Fatalf("%d lines changed", changed)
	}

	fenced := func(target restoreTarget) (Receipt, error) {
		return Restore(ctx, RestoreOptions{Backup: backup, TargetConfigPath: target.configPath, PostgresBin: pgBin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
	}
	comment := func(database string) string {
		var c string
		if err := s.open(s.url(database, "", "", "")).QueryRow(`SELECT coalesce(obj_description('public'::regnamespace,'pg_namespace'),'')`).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	superDB := s.database("")
	if r, err := fenced(newRestoreTarget(t, superDB, s.url(superDB, "", "", "public"))); err != nil || !r.Completed {
		t.Fatal("superuser restore", err)
	}
	role, pw := s.role(managedRestoreRole)
	managedDB := s.database(role)
	if r, err := fenced(newRestoreTarget(t, managedDB, s.url(managedDB, role, pw, "public"))); err != nil || !r.Completed {
		t.Fatal("managed-role restore", err)
	}
	for _, db := range []string{superDB, managedDB} {
		got := restoredState(t, s, db, "public")
		// The source holds no credential fencing would revoke, so every
		// table's row digest equals the source's.
		if !bytes.Equal(got.Catalog, source.Catalog) || !reflect.DeepEqual(got.Sequences, source.Sequences) || got.Database != source.Database || !reflect.DeepEqual(got.Tables, source.Tables) {
			t.Fatal(db, "restored catalog differs from the source")
		}
		if c := comment(db); c != "custom 'comment' ; SCHEMA - public x" {
			t.Fatal(db, "comment", c)
		}
	}
	verify := filepath.Join(privateDir(t), "verify.url")
	vr, vpw := s.role(managedVerifyRole)
	writeSecret(t, verify, []byte(s.url("postgres", vr, vpw, "")+"\n"))
	if r, err := VerifyRestore(ctx, RestoreCheckOptions{Backup: backup, DatabaseURLFile: verify, PostgresBin: pgBin, Timeout: 5 * time.Minute}); err != nil || !r.Dropped {
		t.Fatal("restore check", err, r)
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "agents-cloud-restore-list-*")); len(left) != 0 {
		t.Fatal("restore list left behind", left)
	}

	// Each refusal's grant, run as printed by the superuser, fixes it.
	t.Run("grant then retry", func(t *testing.T) {
		named, _, namedSchema := scheduleSource(t)
		ncfg, err := config.Load(named)
		if err != nil {
			t.Fatal(err)
		}
		namedBackup := filepath.Join(privateDir(t), "named")
		if _, err = Backup(ctx, BackupOptions{Config: ncfg, Output: namedBackup, PostgresBin: pgBin, Timeout: 5 * time.Minute}); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name, schema, backup, privilege string
			setup                           func(role, database string)
		}{
			{"named, no CREATE", namedSchema, namedBackup, "CREATE", nil},
			{"public owned by a third role", "public", backup, "OWNER", func(role, database string) {
				s.exec("ALTER DATABASE " + database + " OWNER TO " + role)
				if _, err := s.open(s.url(database, "", "", "")).Exec("ALTER SCHEMA public OWNER TO " + other); err != nil {
					t.Fatal(err)
				}
			}},
			{"public, NOINHERIT member of the owner", "public", backup, "OWNER", func(role, database string) {
				s.exec("ALTER DATABASE " + database + " OWNER TO " + other)
				s.exec("GRANT " + other + " TO " + role + " WITH INHERIT FALSE")
			}},
			{"plpgsql dropped", namedSchema, namedBackup, "USAGE", func(role, database string) {
				s.exec("ALTER DATABASE " + database + " OWNER TO " + role)
				if _, err := s.open(s.url(database, "", "", "")).Exec("DROP EXTENSION plpgsql"); err != nil {
					t.Fatal(err)
				}
			}},
			{"plpgsql revoked", "public", backup, "USAGE", func(role, database string) {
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
			_, err := Restore(ctx, RestoreOptions{Backup: c.backup, TargetConfigPath: target.configPath, PostgresBin: pgBin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
			p := privilegeError(t, err, c.privilege)
			target.untouched(t, s, c.schema)
			t.Logf("%s: %v", c.name, err)
			// Run the printed statement in the target database as the superuser.
			if _, err := s.open(s.url(database, "", "", "")).Exec(p.Grant); err != nil {
				t.Fatal(c.name, p.Grant, err)
			}
			if r, err := Restore(ctx, RestoreOptions{Backup: c.backup, TargetConfigPath: target.configPath, PostgresBin: pgBin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute}); err != nil || !r.Completed {
				t.Fatal(c.name, "after", p.Grant, err)
			}
		}
	})
}
