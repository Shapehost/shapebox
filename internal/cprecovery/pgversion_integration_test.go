package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
)

// toolDir writes a trusted pg_dump/pg_restore pair. A tool given a version
// reports it and fails anything else; a tool given "" execs the real one.
func toolDir(t *testing.T, real, dumpVersion, restoreVersion string) string {
	t.Helper()
	dir := privateDir(t)
	for name, version := range map[string]string{"pg_dump": dumpVersion, "pg_restore": restoreVersion} {
		body := "#!/bin/sh\nexec " + filepath.Join(real, name) + ` "$@"` + "\n"
		if version != "" {
			body = "#!/bin/sh\n[ \"$1\" = --version ] && echo '" + name + " (PostgreSQL) " + version + "' && exit 0\nexit 99\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// TestClientMajorPreflight checks every command against a real server: the
// configured client tools pass; tools of another major are refused before
// any output, scratch database or dump exists.
func TestClientMajorPreflight(t *testing.T) {
	serverConfig, admin, _ := scheduleSource(t)
	pgBin := os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN")
	ctx := context.Background()
	var major int
	var serverText string
	if err := admin.QueryRow(`SELECT current_setting('server_version_num')::int/10000, split_part(current_setting('server_version'),' ',1)`).Scan(&major, &serverText); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	older, newer := fmt.Sprintf("%d.1", major-1), fmt.Sprintf("%d.1", major+1)

	// Backup: an older pg_dump is refused before the output exists.
	out := privateDir(t)
	_, err = Backup(ctx, BackupOptions{Config: cfg, Output: filepath.Join(out, "old"), PostgresBin: toolDir(t, pgBin, older, older)})
	var m *VersionMismatchError
	if !errors.As(err, &m) || m.Tool != "pg_dump" || m.ToolMajor != major-1 || m.AgainstMajor != major || m.AgainstVersion != serverText {
		t.Fatal("older pg_dump not refused", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("is older than the server %s (major %d)", serverText, major)) {
		t.Fatal(err)
	}
	if _, e := os.Lstat(filepath.Join(out, "old")); !os.IsNotExist(e) {
		t.Fatal("refused backup left output")
	}
	// A newer pg_dump passes the version preflight (pg_dump supports older
	// servers); the fake then fails at the dump stage, not preflight.
	if _, err = Backup(ctx, BackupOptions{Config: cfg, Output: filepath.Join(out, "new"), PostgresBin: toolDir(t, pgBin, newer, newer)}); err == nil || errors.As(err, &m) || !strings.Contains(err.Error(), "dump: pg_dump failed") {
		t.Fatal("newer pg_dump refused at preflight", err)
	}
	// The matching tools back up and record their version.
	man, err := Backup(ctx, BackupOptions{Config: cfg, Output: filepath.Join(out, "ok"), PostgresBin: pgBin})
	if err != nil {
		t.Fatal(err)
	}
	if dump, e := parseVersion(man.PgDump); e != nil || dump.major != major {
		t.Fatal("manifest pg_dump_version", man.PgDump)
	}
	backup := filepath.Join(out, "ok")

	// Verify-restore: pg_restore must equal the scratch server's major.
	secrets := privateDir(t)
	verifyURL := filepath.Join(secrets, "verify.url")
	writeSecret(t, verifyURL, []byte(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")+"\n"))
	before := scratchDatabases(t, admin)
	for _, c := range []struct{ version, against string }{{newer, "server"}, {older, "backup"}} {
		_, err = VerifyRestore(ctx, RestoreCheckOptions{Backup: backup, DatabaseURLFile: verifyURL, PostgresBin: toolDir(t, pgBin, "", c.version)})
		if !errors.As(err, &m) || m.Stage != "restore_check" || m.Against != c.against || m.ToolVersion != c.version {
			t.Fatal("pg_restore", c.version, "not refused", err)
		}
		if scratchDatabases(t, admin) != before {
			t.Fatal("refused check created a scratch database")
		}
	}
	if rc, err := VerifyRestore(ctx, RestoreCheckOptions{Backup: backup, DatabaseURLFile: verifyURL, PostgresBin: pgBin}); err != nil || !rc.Dropped {
		t.Fatal("matching tools", err)
	}

	// The scheduled job refuses at its restore check and keeps no verified
	// entry; the typed reason reaches status.json and the failure gauge that
	// the backup alerts read.
	root := privateDir(t)
	var log bytes.Buffer
	st, err := ScheduleRun{Config: ScheduleConfig{Version: 1, ServerConfig: serverConfig, BackupRoot: root, PostgresBin: toolDir(t, pgBin, "", newer), VerifyDatabaseURLFile: verifyURL,
		Timeout: "10m", Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}, Log: &log, Now: func() time.Time { return time.Now().UTC() }}.Run(ctx)
	want := fmt.Sprintf("restore_check: pg_restore %s (major %d) does not match the target server %s (major %d); use PostgreSQL %d client tools", newer, major+1, serverText, major, major)
	if err == nil || st.Success || st.FailedStage != "verify_restore" || st.Reason != want {
		t.Fatalf("schedule with other-major pg_restore: %v %q", err, st.Reason)
	}
	var saved ScheduleStatus
	if raw, e := os.ReadFile(filepath.Join(root, statusFile)); e != nil || json.Unmarshal(raw, &saved) != nil || saved.Success || saved.FailedStage != "verify_restore" || saved.Reason != want {
		t.Fatalf("status.json does not carry the refusal: %v %+v", e, saved)
	}
	if st.Retention.Verified != 0 {
		t.Fatal("refused scheduled run left a verified entry", st.Retention)
	}
	if text, e := BackupTextfile(st); e != nil || !bytes.Contains(text, []byte("\nagents_cloud_backup_last_run_success 0\n")) {
		t.Fatalf("failure gauge not 0: %v\n%s", e, text)
	}
	if scratchDatabases(t, admin) != before {
		t.Fatal("scheduled refusal created a scratch database")
	}

	// With real client tools of the next major (optional; e.g. pgdg
	// postgresql-client-17 beside a 16 server): their pg_dump backs up the
	// older server, the matching pg_restore cannot read that archive, and
	// their pg_restore is refused against the older server.
	other := os.Getenv("AGENTS_CLOUD_TEST_NEWER_POSTGRES_BIN")
	if other == "" {
		t.Log("AGENTS_CLOUD_TEST_NEWER_POSTGRES_BIN unset; real newer-major tools not exercised")
		return
	}
	newerMan, err := Backup(ctx, BackupOptions{Config: cfg, Output: filepath.Join(out, "newer"), PostgresBin: other})
	if err != nil {
		t.Fatal("newer pg_dump backup", err)
	}
	t.Logf("newer pg_dump %q backed up server %q", newerMan.PgDump, newerMan.Source.ServerVersion)
	_, err = VerifyRestore(ctx, RestoreCheckOptions{Backup: filepath.Join(out, "newer"), DatabaseURLFile: verifyURL, PostgresBin: pgBin})
	if !errors.As(err, &m) || m.Against != "backup" || m.ToolMajor != major || m.AgainstMajor <= major {
		t.Fatal("newer archive with matching pg_restore not refused", err)
	}
	t.Log(err)
	_, err = VerifyRestore(ctx, RestoreCheckOptions{Backup: backup, DatabaseURLFile: verifyURL, PostgresBin: other})
	if !errors.As(err, &m) || m.Against != "server" || m.ToolMajor <= major || m.AgainstMajor != major {
		t.Fatal("newer pg_restore not refused", err)
	}
	t.Log(err)
	if scratchDatabases(t, admin) != before {
		t.Fatal("refused check created a scratch database")
	}
}
