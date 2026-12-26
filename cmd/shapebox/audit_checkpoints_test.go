package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckpointCLITrustInputs(t *testing.T) {
	dir := t.TempDir()
	path, db := filepath.Join(dir, "set"), filepath.Join(dir, "url")
	id, key := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	raw := fmt.Sprintf(`{"seq":1,"created_micros":12,"installation_id":"%s","row_hash":"%s","key_id":"%s","mac_key_id":"%s","signature":"%s"}`, id, id, fmt.Sprintf("%x", sha256.Sum256(bytes.Repeat([]byte{0xcd}, 32))), id, key+key)
	for name, value := range map[string]string{path: raw, db: "postgres://localhost:1/test?sslmode=disable"} {
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
	args := []string{"verify-checkpoints", "--database-url-file", db, "--checkpoints", path, "--installation-id", id, "--public-key", key, "--sha256", pin}
	var out bytes.Buffer
	if err := auditCommand(args, &out); !errors.Is(err, errAuditVerifyFailed) {
		t.Fatalf("invalid signature before database access: %v", err)
	}
	var report checkpointReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Result != "fail" || report.Failure == nil || report.Failure.Kind != "signature_invalid" || report.Failure.Seq != 1 || report.MACChecked || report.Digest != pin {
		t.Fatalf("unexpected report %s", out.Bytes())
	}
	if err := auditCommand(args, checkpointOutputFailure{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("output error: %v", err)
	}
	for _, extra := range [][]string{{"--public-key", key}, {"--sha256", pin}, {"--installation-id", id}, {"--checkpoints", path}, {"--database-url-file", db}, {"--allow-writer"}, {"--from-seq", "2"}, {"--timeout", "0"}} {
		if err := auditCommand(append(args, extra...), io.Discard); err == nil || err.Error() != checkpointUsage {
			t.Errorf("accepted %v: %v", extra, err)
		}
	}
	for _, extra := range [][]string{
		{"--retention-boundary", "--retention-boundary=false", "--proposed-cut=1"},
		{"--retention-boundary=1"}, {"--retention-boundary=false"}, {"--retention-boundary", "--retention-boundary"},
		{"--timeout=1s", "--timeout=2s"},
		{"--require-exact-age-cut"}, {"--proposed-cut=1", "--require-exact-age-cut=false"},
		{"--proposed-cut=1", "--require-exact-age-cut", "--require-exact-age-cut"},
		{"--retained-rows-pin"}, {"--retained-rows-pin", "--rows-pin", "--proposed-cut=1"},
		{"--retained-rows-pin", "--proposed-cut=1", "--require-exact-age-cut"},
		{"--retained-rows-pin=false", "--rows-pin", "--proposed-cut=1", "--require-exact-age-cut"},
		{"--retained-rows-pin", "--retained-rows-pin", "--rows-pin", "--proposed-cut=1", "--require-exact-age-cut"},
		{"--retained-rows-pin", "--rows-pin", "--proposed-cut=9223372036854775807", "--require-exact-age-cut"},
		{"--rows-pin"}, {"--rows-pin", "--retention-boundary"},
		{"--rows-pin=false", "--proposed-cut=0"}, {"--rows-pin", "--rows-pin", "--proposed-cut=0"},
		{"--previous-boundary=1"}, {"--previous-boundary=1", "--retention-boundary"},
		{"--previous-boundary=1", "--proposed-cut=1", "--retention-boundary"},
		{"--previous-boundary=1", "--previous-boundary=1", "--proposed-cut=1"},
		{"--previous-boundary=0", "--proposed-cut=1"}, {"--previous-boundary=2", "--proposed-cut=1"},
		{"--previous-boundary=-1", "--proposed-cut=1"}, {"--previous-boundary=+1", "--proposed-cut=1"},
		{"--previous-boundary=01", "--proposed-cut=1"}, {"--previous-boundary=", "--proposed-cut=1"},
		{"--previous-boundary=9223372036854775807", "--proposed-cut=9223372036854775807"},
		{"--previous-boundary=9223372036854775808", "--proposed-cut=1"},
		{"--proposed-cut", "0", "--proposed-cut", "1"}, {"--retention-boundary", "--proposed-cut=1"},
		{"--proposed-cut=-1"}, {"--proposed-cut=01"}, {"--proposed-cut=+1"}, {"--proposed-cut="}, {"--proposed-cut=9223372036854775808"},
	} {
		out.Reset()
		if err := auditCommand(append(args, extra...), &out); err == nil || err.Error() != checkpointUsage || out.Len() != 0 {
			t.Fatalf("unexpected proposed cut handling %v: %v", extra, err)
		}
	}
	out.Reset()
	if err := auditCommand(append(args, "--proposed-cut=0"), &out); !errors.Is(err, errAuditVerifyFailed) || bytes.Contains(out.Bytes(), []byte("proposed_cut")) {
		t.Fatalf("invalid signature exposed cut: %v", err)
	}
	out.Reset()
	if err := auditCommand(append(args, "--previous-boundary=1", "--proposed-cut=1"), &out); !errors.Is(err, errAuditVerifyFailed) ||
		bytes.Contains(out.Bytes(), []byte("proposed_cut")) || bytes.Contains(out.Bytes(), []byte("last_signed_seq")) {
		t.Fatalf("invalid signature exposed retained coverage: %v", err)
	}
	for _, bad := range []string{strings.ToUpper(pin), strings.Repeat("0", 64), pin[:60], key} {
		args[len(args)-1] = bad
		out.Reset()
		if err := auditCommand(args, &out); err == nil || errors.Is(err, errAuditVerifyFailed) || out.Len() != 0 {
			t.Errorf("unexpected verification with invalid pin: %v", err)
		}
	}
}

type checkpointOutputFailure struct{}

func (checkpointOutputFailure) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestAuditRejectsBlankURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(path, []byte("  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	if db, err := auditDB(path); err == nil {
		db.Close()
		t.Fatal("blank URL used database defaults")
	}
}

func TestAuditRetentionConflictingFlags(t *testing.T) {
	for _, extra := range [][]string{{"--database-url-file=second"}, {"--timeout=1s", "--timeout=2s"}, {"--checkpoint-candidate", "--checkpoint-candidate=false"}, {"--checkpoint-candidate=1"}, {"--checkpoint-candidate=false"}} {
		args := append([]string{"check-retention", "--database-url-file=first"}, extra...)
		if err := auditCommand(args, io.Discard); err == nil || !strings.HasPrefix(err.Error(), "usage: shapebox audit check-retention") {
			t.Fatal("accepted conflicting review flags", extra, err)
		}
	}
}
