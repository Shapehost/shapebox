package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditReviewRestoredSourceTrustInputs(t *testing.T) {
	key, id, sign := checkpointTestSigner(t)
	dir := t.TempDir()
	history, backup, url := filepath.Join(dir, "history"), filepath.Join(dir, "backup"), filepath.Join(dir, "url")
	write := func(path, value string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
	}
	// The independently signed backup conflicts with the checkpoint at
	// the same sequence. Reject it before any database connection.
	write(url, "postgres://reader:private-password@localhost:1/test?sslmode=disable")
	row := sha256.Sum256([]byte("row"))
	conflict := sha256.Sum256([]byte("other row"))
	first, later := sign(3, row[:]), sign(6, conflict[:])
	values := map[string]string{
		"database-url-file": url, "installation-id": fmt.Sprintf("%x", id), "public-key": fmt.Sprintf("%x", key),
		"checkpoints": history, "sha256": write(history, first+later),
		"backup-checkpoint": backup, "backup-sha256": write(backup, sign(3, conflict[:])),
	}
	reject := func(kind string, extra ...string) {
		t.Helper()
		var out bytes.Buffer
		args := []string{"audit", "review-restored-source"}
		for k, v := range values {
			args = append(args, "--"+k, v)
		}
		err := run(append(args, extra...), &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private-password") {
			t.Fatalf("expected refusal without evidence, got %v, %q", err, out.String())
		}
		switch kind {
		case "verification":
			if !errors.Is(err, errAuditVerifyFailed) {
				t.Fatalf("expected verification refusal, got %v", err)
			}
		case "usage":
			if err.Error() != restoredSourceUsage {
				t.Fatalf("expected usage, got %v", err)
			}
		case "input":
			if errors.Is(err, errAuditVerifyFailed) || err.Error() == restoredSourceUsage || !strings.Contains(err.Error(), "checkpoint") {
				t.Fatalf("expected checkpoint input refusal, got %v", err)
			}
		}
	}
	reject("verification", "--timeout=10s")
	for k, v := range maps.Clone(values) {
		reject("usage", "--"+k, v)
		delete(values, k)
		reject("usage")
		values[k] = v
	}
	for _, args := range [][]string{{"--allow-writer"}, {"--from-seq=3"}, {"--proposed-cut=1"}, {"--retention-boundary"}, {"--timeout=0"}, {"--timeout=-1s"}, {"--timeout=1s", "--timeout=1s"}, {"unexpected"}} {
		reject("usage", args...)
	}
	for _, name := range []string{"installation-id", "public-key", "sha256", "backup-sha256"} {
		original := values[name]
		for _, bad := range []string{"", strings.Repeat("AB", 32), strings.Repeat("0", 64), original[2:], strings.Repeat("x", 64)} {
			values[name] = bad
			reject("usage")
		}
		values[name] = original
	}
	for _, name := range []string{"sha256", "backup-sha256"} {
		original := values[name]
		values[name] = strings.Repeat("ab", 32)
		reject("input")
		values[name] = original
	}
	values["backup-checkpoint"] = history
	reject("usage")
	values["backup-checkpoint"] = backup
	values["backup-sha256"] = write(backup, first+later)
	reject("input")
	values["backup-sha256"] = write(backup, first)
	for _, file := range []string{backup, history} {
		if err := os.Chmod(file, 0640); err != nil {
			t.Fatal(err)
		}
		reject("input")
		if err := os.Chmod(file, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A later anchor is absent from the restore, but it must still be signed.
	values["sha256"] = write(history, first+strings.Replace(later, `"seq":6`, `"seq":7`, 1))
	reject("verification")
}
