//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const restartSelectorName = "selector"

// The custodian retains the original digest. Only canonical selector
// bytes go to the publisher, which exits before any responder starts.
func publishRestartSelector(t *testing.T, raw []byte) string {
	t.Helper()
	if len(raw) > maxQualifiedSelectorSize {
		t.Fatal("oversized selector")
	}
	pin := sha256.Sum256(raw)
	if _, err := decodeQualifiedIssuerSelector(raw, pin); err != nil {
		t.Fatal("invalid selector", err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRestartSelectorPublisher$")
	cmd.Dir = dir
	cmd.Env = []string{"SHAPEBOX_TEST_SELECTOR_PUBLISHER=1", "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = bytes.NewReader(raw)
	if err := cmd.Run(); err != nil {
		t.Fatal("selector publisher failed", err)
	}
	path := filepath.Join(dir, restartSelectorName)
	file, err := openQualifiedSelector(ctx, path, pin)
	if err != nil {
		t.Fatal("published selector differs from supervisor input", err)
	}
	file.close()
	return path
}

func TestRestartSelectorPublisher(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_SELECTOR_PUBLISHER") != "1" {
		t.Skip("one-shot selector publisher")
	}
	dir, err := os.Stat(".")
	if err != nil || dir.Mode() != os.ModeDir|0700 {
		t.Fatal("private selector directory required", err)
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxQualifiedSelectorSize+1))
	defer clear(raw)
	if err != nil || len(raw) > maxQualifiedSelectorSize {
		t.Fatal("invalid selector input", err)
	}
	if _, err := decodeQualifiedIssuerSelector(raw, sha256.Sum256(raw)); err != nil {
		t.Fatal("noncanonical selector", err)
	}
	file, err := os.OpenFile(restartSelectorName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("writing selector", err, closeErr)
	}
	syncCustodyDirectory(t, restartSelectorName)
}
