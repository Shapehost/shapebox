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
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := restartPublisherCommand(t, ctx, dir, raw)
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

func restartPublisherCommand(t *testing.T, ctx context.Context, dir string, raw []byte) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRestartSelectorPublisher$")
	cmd.Dir = dir
	cmd.Env = []string{"SHAPEBOX_TEST_SELECTOR_PUBLISHER=1", "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = bytes.NewReader(raw)
	return cmd
}

func TestRestartSelectorPublication(t *testing.T) {
	selector, _ := qualifiedSelectorFixture(t)
	raw, _, err := selector.encode()
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(dir string, input []byte, reason string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		out, err := restartPublisherCommand(t, ctx, dir, input).CombinedOutput()
		if err == nil || ctx.Err() != nil || !bytes.Contains(out, []byte(reason)) {
			t.Fatal("expected publisher refusal", reason, err)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	refuse(dir, append(bytes.Clone(raw), '\n'), "noncanonical selector")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("invalid selector left publication artifacts", err)
	}

	path := publishRestartSelector(t, raw)
	before, err := os.Lstat(path)
	if err != nil || before.Mode() != 0600 {
		t.Fatal("expected private selector", err)
	}
	selector.Key[0] ^= 1
	other, _, err := selector.encode()
	if err != nil || bytes.Equal(raw, other) {
		t.Fatal("invalid replacement fixture", err)
	}
	refuse(filepath.Dir(path), other, "selector already published")
	after, err := os.Lstat(path)
	if err != nil || after.Mode() != before.Mode() || !os.SameFile(before, after) {
		t.Fatal("selector identity or mode changed", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("selector contents changed", err)
	}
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
	if os.IsExist(err) {
		t.Fatal("selector already published")
	}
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
