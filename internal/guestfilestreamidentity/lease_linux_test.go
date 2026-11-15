//go:build linux

package guestfilestreamidentity

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func rootDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root Linux fixture required")
	}
	return filepath.Join(t.TempDir(), "identity")
}
func TestLeaseEpochRestartAndCancellation(t *testing.T) {
	dir := rootDir(t)
	ctx := context.Background()
	closeServer, e := serve(ctx, dir, "boot", "first")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e := acquire(ctx, dir, "boot", "old"); e == nil {
		t.Fatal("old epoch accepted")
	}
	if _, _, e := acquire(ctx, dir, "other", "first"); e == nil {
		t.Fatal("foreign boot accepted")
	}
	lease, release, e := acquire(ctx, dir, "boot", "first")
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	if _, e := serve(ctx, dir, "boot", "replacement"); e == nil {
		t.Fatal("active socket replaced")
	}
	closeServer()
	select {
	case <-lease.Done():
	case <-time.After(time.Second):
		t.Fatal("lease survived service shutdown")
	}
	next, e := serve(ctx, dir, "boot", "second")
	if e != nil {
		t.Fatal(e)
	}
	defer next()
	if _, _, e := acquire(ctx, dir, "boot", "first"); e == nil {
		t.Fatal("stale upload accepted after restart")
	}
	_, release2, e := acquire(ctx, dir, "boot", "second")
	if e != nil {
		t.Fatal(e)
	}
	release2()
}
func TestProtectedPaths(t *testing.T) {
	dir := rootDir(t)
	if e := os.Mkdir(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := serve(context.Background(), dir, "b", "e"); e == nil {
		t.Fatal("unprotected directory accepted")
	}
	os.Chmod(dir, 0700)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("untouched"), 0600)
	os.Symlink(target, filepath.Join(dir, "identity.sock"))
	if _, e := serve(context.Background(), dir, "b", "e"); e == nil {
		t.Fatal("symlink adopted")
	}
	raw, _ := os.ReadFile(target)
	if string(raw) != "untouched" {
		t.Fatal("target changed")
	}
}
func TestLeaseParentCancellationAndBoundedClients(t *testing.T) {
	dir := rootDir(t)
	closeServer, e := serve(context.Background(), dir, "boot", "epoch")
	if e != nil {
		t.Fatal(e)
	}
	defer closeServer()
	ctx, cancel := context.WithCancel(context.Background())
	lease, release, e := acquire(ctx, dir, "boot", "epoch")
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case <-lease.Done():
	case <-time.After(time.Second):
		t.Fatal("parent cancellation lost")
	}
	release()
	// An unframed caller cannot prevent orderly service shutdown.
	c, e := net.Dial("unix", filepath.Join(dir, "identity.sock"))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	done := make(chan struct{})
	go func() { closeServer(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unframed caller blocked shutdown")
	}
}

func TestServiceLossCancelsAndReapsSubprocess(t *testing.T) {
	dir := rootDir(t)
	stop, e := serve(context.Background(), dir, "boot", "epoch")
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	ctx, release, e := acquire(context.Background(), dir, "boot", "epoch")
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
	cmd.WaitDelay = time.Second
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	stop()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case e := <-done:
		if e == nil || ctx.Err() == nil {
			t.Fatal("lost lease reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subprocess not reaped")
	}
}
