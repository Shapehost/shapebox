package cprecovery

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Occupy the last key destination after preflight and a real pg_restore.
// Neither the earlier CA writes nor the restored data suffice for startup.
func checkInterruptedKeyInstall(t *testing.T, target pgServer, owner, pw, backup, manifest, pgBin string) KeyIdentity {
	t.Helper()
	name := target.database(owner)
	dsn := target.url(name, owner, pw, "public")
	fresh := newRestoreTarget(t, name, dsn)
	dir, err := filepath.EvalSymlinks(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		script := "#!/bin/sh\nset -eu\n" + quote(filepath.Join(pgBin, tool)) + " \"$@\"\n"
		if tool == "pg_restore" {
			script += "case \" $* \" in *' --dbname='*) umask 077; set -C; printf occupied > " + quote(fresh.cfg.ExecutionSigningKeyFile) + ";; esac\n"
		}
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	o := RestoreOptions{Backup: backup, TargetConfigPath: fresh.configPath, PostgresBin: dir,
		Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute}
	r, err := Restore(t.Context(), o)
	if !errors.Is(err, ErrRefused) || r.Completed || r.FailedStage != "install_keys" || r.Fencing == nil {
		t.Fatalf("expected fenced key installation failure, got stage=%q error=%v", r.FailedStage, err)
	}
	for _, path := range []string{fresh.cfg.NodeCACertFile, fresh.cfg.NodeCAKeyFile} {
		if info, err := os.Stat(path); err != nil || info.Size() == 0 || info.Mode().Perm() != 0600 {
			t.Fatal("expected a partial private CA installation", err)
		}
	}
	if data, err := os.ReadFile(fresh.cfg.ExecutionSigningKeyFile); err != nil || string(data) != "occupied" {
		t.Fatal("existing key destination overwritten", err)
	}
	var fenced bool
	if err := target.open(dsn).QueryRow(`SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id='old-session'`).Scan(&fenced); err != nil || !fenced {
		t.Fatal("restored session was not fenced", err)
	}
	raw, err := os.ReadFile(fresh.cfg.RecoveryReceiptFile)
	var refusal Receipt
	if err != nil || json.Unmarshal(raw, &refusal) != nil || refusal.Completed || refusal.FailedStage != "install_keys" || refusal.BackupManifestSHA256 != manifest || refusal.Fencing == nil {
		t.Fatal("expected a refusal for the retained backup", err)
	}
	if _, err := LoadReceipt(fresh.cfg.RecoveryReceiptFile); err == nil {
		t.Fatal("partial installation allowed startup")
	}
	o.PostgresBin = pgBin
	if retry, err := Restore(t.Context(), o); !errors.Is(err, ErrRefused) || retry.Completed || !strings.Contains(err.Error(), "target_configuration") {
		t.Fatal("unexpected result retrying with partial outputs", err)
	}
	// A new output directory alone cannot turn the used database into a fresh target.
	o.TargetConfigPath = newRestoreTarget(t, name, dsn).configPath
	if retry, err := Restore(t.Context(), o); !errors.Is(err, ErrRefused) || retry.Completed || !strings.Contains(err.Error(), "restore requires a fresh installation") {
		t.Fatal("unexpected result retrying the used database", err)
	}
	return r.Keys
}
