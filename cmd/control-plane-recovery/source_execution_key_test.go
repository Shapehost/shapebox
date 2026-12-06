package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// OPS-05 K5 Q5a: `restore --mode fenced` has no default for
// --source-execution-key. Without it, or with an unknown value, the command
// refuses with the list of choices before it opens a publication backend or
// reads the backup.
func TestFencedRestoreRequiresSourceExecutionKeyFlag(t *testing.T) {
	dir := t.TempDir()
	base := []string{"--backup", filepath.Join(dir, "absent-backup"), "--target-config", filepath.Join(dir, "absent-server.json"),
		"--postgres-bin", filepath.Join(dir, "absent-bin"), "--mode", "fenced", "--publication-backend", filepath.Join(dir, "absent-backend.json")}
	for _, c := range []struct {
		extra []string
		want  string
	}{
		{nil, "fenced restore requires --source-execution-key: retained ("},
		{[]string{"--source-execution-key", ""}, "fenced restore requires --source-execution-key: retained ("},
		{[]string{"--source-execution-key", "revoked"}, "unknown --source-execution-key value; fenced restore requires --source-execution-key"},
	} {
		out, err := run(context.Background(), "restore", append(append([]string{}, base...), c.extra...))
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "compromised (") {
			t.Fatalf("%v: %v", c.extra, err)
		}
		if out != nil {
			t.Fatalf("%v: emitted a result %v", c.extra, out)
		}
	}
	// With a disposition the same command gets past the key check: the next
	// refusal is the absent publication backend configuration.
	for _, v := range []string{"retained", "compromised"} {
		_, err := run(context.Background(), "restore", append(append([]string{}, base...), "--source-execution-key", v))
		if err == nil || err.Error() != "publication backend configuration unavailable" {
			t.Fatalf("%s: %v", v, err)
		}
	}
	// Takeover still refuses the flag.
	_, err := run(context.Background(), "restore", []string{"--backup", filepath.Join(dir, "absent-backup"), "--keys", "/k", "--wrapping-key", "/w",
		"--target-config", filepath.Join(dir, "absent-server.json"), "--postgres-bin", filepath.Join(dir, "absent-bin"), "--mode", "takeover",
		"--attestation", "/a", "--source-execution-key", "retained"})
	if err == nil || !strings.Contains(err.Error(), "applies only to fenced restore") {
		t.Fatal("takeover accepted --source-execution-key", err)
	}
}

func TestUsageShowsSourceExecutionKeyRequired(t *testing.T) {
	if !strings.Contains(usage, "--mode fenced --source-execution-key retained|compromised\n") || strings.Contains(usage, "[--source-execution-key") {
		t.Fatal("usage does not show --source-execution-key as required for fenced restore")
	}
}
