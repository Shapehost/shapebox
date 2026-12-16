package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestAuditVerifyUsage(t *testing.T) {
	for _, args := range [][]string{
		{"audit"},
		{"audit", "check"},
		{"audit", "verify"},
		{"audit", "verify", "--config", "/a", "--database-url-file", "/b"},
		{"audit", "verify", "--database-url-file", "/b", "--from-seq", "0"},
		{"audit", "verify", "--database-url-file", "/b", "extra"},
	} {
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || err.Error() != auditVerifyUsage || out.Len() != 0 || commandFailure(err, io.Discard) != 1 {
			t.Fatal(args, err)
		}
	}
	if commandFailure(errAuditVerifyFailed, io.Discard) != 4 || commandFailure(errors.New("x"), io.Discard) != 1 {
		t.Fatal("exit codes")
	}
	if err := run([]string{"audit", "verify", "--database-url-file", "relative.url"}, io.Discard); err == nil || err.Error() != "database URL file unreadable" {
		t.Fatal(err)
	}
}

func TestAuditReceiptOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt.json")
	receipt := audit.NewVerifier(1).Finish(0, make([]byte, 32))
	digest, _ := audit.Digest(receipt)
	var saved bytes.Buffer
	if err := writeAuditReceipt(&saved, receipt, digest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, saved.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"audit", "verify-receipt", "--receipt", path, "--sha256", digest}
	var out bytes.Buffer
	if err := run(args, &out); err != nil || out.String() != saved.String() {
		t.Fatal("offline receipt", err)
	}
	reject := func(a []string) {
		t.Helper()
		out.Reset()
		err := run(a, &out)
		if err == nil || commandFailure(err, io.Discard) != 1 || out.Len() != 0 || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid offline verification", err)
		}
	}
	reject(args[:4])
	reject(append(args, "--allow-writer"))
	reject(append(args[:5:5], strings.ToUpper(digest)))
	for _, bad := range []string{"private", strings.Repeat("x", audit.MaxReceiptBytes+1)} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		reject(args)
	}
}

func TestAuditRetentionUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"--database-url-file", "/unused", "--allow-writer"}, {"--database-url-file", "/unused", "--from-seq", "2"}, {"--database-url-file", "/unused", "--timeout", "0s"}} {
		var out bytes.Buffer
		err := run(append([]string{"audit", "check-retention"}, args...), &out)
		if err == nil || !strings.HasPrefix(err.Error(), "usage: shapebox audit check-retention") || out.Len() != 0 {
			t.Fatal(args, err)
		}
	}
}

func TestAuditRetentionWarningUsage(t *testing.T) {
	for _, flags := range [][]string{{"0s"}, {"-1h"}, {"1ns"}, {"9601h"}, {"invalid"}, {"1h", "--warn-within", "2h"}} {
		var out bytes.Buffer
		err := run(append([]string{"audit", "check-retention", "--database-url-file", "/unused", "--warn-within"}, flags...), &out)
		if err == nil || !strings.HasPrefix(err.Error(), "usage: shapebox audit check-retention") || out.Len() != 0 {
			t.Fatal(flags, err)
		}
	}
}
