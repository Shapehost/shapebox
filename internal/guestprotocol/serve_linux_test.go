//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestShutdownCancelsAndReapsActiveExec(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("credential-switch test requires root lab")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveWithMaintenance(ctx, listener, HandleContext, func(context.Context, time.Time) error { return nil }, time.Minute, time.Second)
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pidfile := filepath.Join(t.TempDir(), "pid")
	r := testExec("/bin/sh", "-c", "echo $$ > \"$1\"; exec /bin/sleep 30", "sh", pidfile)
	r.TimeoutMS = 30000
	if err := WriteFrame(conn, Request{Version: 1, ID: "shutdown", Op: "exec", Exec: r}); err != nil {
		t.Fatal(err)
	}
	var pid int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(pidfile)
		if err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			if pid > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("child never started")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("child %d survives shutdown: %v", pid, err)
	}
}
