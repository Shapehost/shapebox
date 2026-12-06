package cprecovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParsePostgresVersion(t *testing.T) {
	for in, want := range map[string]clientVersion{
		"pg_dump (PostgreSQL) 16.16":                                    {"16.16", 16},
		"pg_restore (PostgreSQL) 17.2":                                  {"17.2", 17},
		"pg_dump (PostgreSQL) 16beta1":                                  {"16beta1", 16},
		"pg_restore (PostgreSQL) 18rc1":                                 {"18rc1", 18},
		"pg_dump (PostgreSQL) 19devel":                                  {"19devel", 19},
		"pg_dump (PostgreSQL) 16.4 (Debian 16.4-1.pgdg120+1)":           {"16.4", 16},
		"pg_restore (PostgreSQL) 16.10 (Ubuntu 16.10-0ubuntu0.24.04.1)": {"16.10", 16},
		"pg_dump (PostgreSQL) 17.12 (Debian 17.12-1.pgdg13+1)\n":        {"17.12", 17},
		"16.4 (Debian 16.4-1.pgdg120+1)":                                {"16.4", 16},
		"10.23":                                                         {"10.23", 10},
	} {
		got, err := parseVersion(in)
		if err != nil || got != want {
			t.Errorf("parseVersion(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "pg_dump (PostgreSQL) ", "9.6.24", "pg_dump (PostgreSQL) 9.6.24", "beta1", "pg_dump (PostgreSQL) x16", "1600.1", "psql (PostgreSQL) 16.4"} {
		if v, err := parseVersion(in); err == nil {
			t.Errorf("parseVersion(%q) accepted as %+v", in, v)
		}
	}
	for _, c := range []struct {
		text, num string
		want      clientVersion
	}{
		{"16.16 (Debian 16.16-1.pgdg13+1)", "160016", clientVersion{"16.16", 16}},
		{"17.2", "170002", clientVersion{"17.2", 17}},
		{"16beta1", "160000", clientVersion{"16beta1", 16}},
		{"10.0", "100000", clientVersion{"10.0", 10}},
	} {
		if got, err := parseServerVersion(c.text, c.num); err != nil || got != c.want {
			t.Errorf("parseServerVersion(%q,%q) = %+v, %v", c.text, c.num, got, err)
		}
	}
	for _, num := range []string{"", "90624", "x", "10000000"} {
		if _, err := parseServerVersion("9.6.24", num); err == nil {
			t.Errorf("server_version_num %q accepted", num)
		}
	}
}

func v(number string, major int) clientVersion { return clientVersion{number, major} }

func mismatch(t *testing.T, err error) *VersionMismatchError {
	t.Helper()
	var m *VersionMismatchError
	if !errors.As(err, &m) || !errors.Is(err, ErrRefused) {
		t.Fatalf("want a typed version refusal, got %v", err)
	}
	return m
}

func TestClientServerMajorRule(t *testing.T) {
	// Backup: pg_dump dumps its own or an older server, never a newer one.
	if checkDump("preflight", v("16.16", 16), v("16.4", 16)) != nil || checkDump("preflight", v("17.2", 17), v("16.16", 16)) != nil {
		t.Fatal("pg_dump of the same or a newer major refused")
	}
	err := checkDump("preflight", v("16.16", 16), v("17.2", 17))
	if m := mismatch(t, err); m.Tool != "pg_dump" || m.Against != "server" || m.ToolMajor != 16 || m.AgainstMajor != 17 {
		t.Fatalf("%+v", m)
	}
	if err.Error() != "control-plane recovery refused: preflight: pg_dump 16.16 (major 16) is older than the server 17.2 (major 17); use PostgreSQL 17 or newer client tools" {
		t.Fatal(err)
	}

	// Restore and verify-restore: pg_restore must equal the target server's
	// major in both directions.
	if checkRestoreServer("target_preflight", v("16.16", 16), v("16.4", 16)) != nil {
		t.Fatal("same-major pg_restore refused")
	}
	err = checkRestoreServer("target_preflight", v("17.12", 17), v("16.16", 16))
	if m := mismatch(t, err); m.Tool != "pg_restore" || m.Against != "server" || m.ToolMajor != 17 || m.AgainstMajor != 16 {
		t.Fatalf("%+v", m)
	}
	if err.Error() != "control-plane recovery refused: target_preflight: pg_restore 17.12 (major 17) does not match the target server 16.16 (major 16); use PostgreSQL 16 client tools" {
		t.Fatal(err)
	}
	if m := mismatch(t, checkRestoreServer("restore_check", v("16.16", 16), v("17.2", 17))); m.Stage != "restore_check" || m.ToolMajor != 16 || m.AgainstMajor != 17 {
		t.Fatalf("%+v", m)
	}

	// The archive: pg_restore reads archives from its own or older pg_dump.
	if checkArchive("target_configuration", v("16.16", 16), v("16.4", 16)) != nil || checkArchive("target_configuration", v("17.2", 17), v("16.16", 16)) != nil {
		t.Fatal("archive from the same or an older pg_dump refused")
	}
	err = checkArchive("target_configuration", v("16.16", 16), v("17.12", 17))
	if m := mismatch(t, err); m.Against != "backup" || m.ToolMajor != 16 || m.AgainstMajor != 17 {
		t.Fatalf("%+v", m)
	}
	if err.Error() != "control-plane recovery refused: target_configuration: backup was written by pg_dump 17.12 (major 17), which pg_restore 16.16 (major 16) cannot read; restore it with PostgreSQL 17 client tools into a PostgreSQL 17 server" {
		t.Fatal(err)
	}
	// Every reason fits the schedule status reason bound.
	if len(sanitizeReason(err)) >= 300 {
		t.Fatal("reason truncated")
	}
}

// fakeTools writes pg_dump and pg_restore scripts that report the given
// versions and otherwise exit with listExit (99 marks "must not run").
func fakeTools(t *testing.T, dump, restore string, listExit int) tools {
	t.Helper()
	dir := privateDir(t)
	for name, version := range map[string]string{"pg_dump": dump, "pg_restore": restore} {
		body := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '" + name + " (PostgreSQL) " + version + "'; exit 0; fi\n"
		if name == "pg_restore" {
			body += "[ \"$1\" = --list ] && exit " + strconv.Itoa(listExit) + "\n"
		}
		body += "exit 99\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	tl, err := locateTools(real)
	if err != nil {
		t.Fatal(err)
	}
	return tl
}

func TestRestoreToolChecksArchive(t *testing.T) {
	ctx := context.Background()
	recorded := VerifiedBackup{Dir: privateDir(t)}
	recorded.Manifest.PgDump = "pg_dump (PostgreSQL) 17.12 (Debian 17.12-1.pgdg13+1)"
	if _, err := restoreTool(ctx, "target_configuration", fakeTools(t, "16.16", "16.16", 99), recorded); mismatch(t, err).AgainstVersion != "17.12" {
		t.Fatal(err)
	}
	got, err := restoreTool(ctx, "target_configuration", fakeTools(t, "17.2", "17.2", 99), recorded)
	if err != nil || got != v("17.2", 17) {
		t.Fatal(got, err)
	}
	recorded.Manifest.PgDump = "pg_dump (PostgreSQL) 9.6.24"
	if _, err = restoreTool(ctx, "restore_check", fakeTools(t, "16.16", "16.16", 99), recorded); err == nil || !strings.Contains(err.Error(), "unsupported pg_dump version") {
		t.Fatal(err)
	}

	// A manifest written before pg_dump_version was kept: pg_restore must be
	// able to list the archive.
	legacy := VerifiedBackup{Dir: recorded.Dir}
	legacy.Manifest.Source.ServerVersion = "16.16"
	if _, err = restoreTool(ctx, "restore_check", fakeTools(t, "16.16", "16.16", 0), legacy); err != nil {
		t.Fatal(err)
	}
	if _, err = restoreTool(ctx, "restore_check", fakeTools(t, "15.8", "15.8", 1), legacy); err == nil || !strings.Contains(err.Error(), "pg_restore 15.8 cannot read this backup's archive; use the client tools of the source server (16.16) or newer") {
		t.Fatal(err)
	}
	if _, err = restoreTool(ctx, "restore_check", fakeTools(t, "16.16", "9.6.24", 0), legacy); err == nil || !strings.Contains(err.Error(), "version unsupported") {
		t.Fatal(err)
	}
}
