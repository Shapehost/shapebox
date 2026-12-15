package hostruntime

import (
	"bufio"
	"context"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeGuest(t *testing.T, handshake string, responses ...func(net.Conn)) string {
	t.Helper()
	dir, e := os.MkdirTemp("", "host-vsock-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "v.sock")
	listener, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, respond := range responses {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				line, e := bufio.NewReader(conn).ReadString('\n')
				if e != nil {
					return
				}
				if line != "CONNECT 1024\n" {
					t.Error("unexpected guest port")
				}
				conn.Write([]byte(handshake))
				if respond != nil {
					respond(conn)
				}
			}()
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	return path
}
func TestGuestFrameAndHandshake(t *testing.T) {
	path := fakeGuest(t, "OK 12345\n", func(conn net.Conn) {
		var r guestprotocol.Request
		if e := guestprotocol.ReadFrame(conn, &r); e != nil {
			t.Error(e)
			return
		}
		guestprotocol.WriteFrame(conn, guestprotocol.Response{Version: 1, ID: r.ID, Capabilities: []string{"exec-v1"}})
	})
	r, e := guestRequest(context.Background(), path, guestprotocol.Request{Version: 1, ID: "ready", Op: "ready"})
	if e != nil || len(r.Capabilities) != 1 {
		t.Fatal(r, e)
	}
}
func TestGuestRejectsHandshakeAndResponseIdentity(t *testing.T) {
	for _, line := range []string{"NO 1\n", "OK 0\n", "OK 1 extra\n", "OK 0001\n", strings.Repeat("x", 80) + "\n"} {
		t.Run(strings.TrimSpace(line), func(t *testing.T) {
			path := fakeGuest(t, line, nil)
			if _, e := guestRequest(context.Background(), path, guestprotocol.Request{Version: 1, ID: "ready", Op: "ready"}); e == nil {
				t.Fatal("accepted bad handshake")
			}
		})
	}
	path := fakeGuest(t, "OK 9\n", func(c net.Conn) {
		var r guestprotocol.Request
		guestprotocol.ReadFrame(c, &r)
		guestprotocol.WriteFrame(c, guestprotocol.Response{Version: 1, ID: "other"})
	})
	if _, e := guestRequest(context.Background(), path, guestprotocol.Request{Version: 1, ID: "ready", Op: "ready"}); e == nil {
		t.Fatal("accepted mismatched response")
	}
}
func TestGuestDeadline(t *testing.T) {
	path := fakeGuest(t, "", func(c net.Conn) { var b [1]byte; c.Read(b[:]) })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, e := guestRequest(ctx, path, guestprotocol.Request{Version: 1, ID: "ready", Op: "ready"}); e == nil {
		t.Fatal("accepted stalled guest")
	}
	if time.Since(start) > time.Second {
		t.Fatal("deadline unbounded")
	}
}
func TestGuestExecRejectsIncompleteExecution(t *testing.T) {
	for _, result := range []guestprotocol.ExecResult{{ExitCode: 1}, {TimedOut: true}, {Canceled: true}, {Truncated: true}} {
		path := fakeGuest(t, "OK 9\n", func(c net.Conn) {
			var r guestprotocol.Request
			guestprotocol.ReadFrame(c, &r)
			guestprotocol.WriteFrame(c, guestprotocol.Response{Version: 1, ID: r.ID, Exec: &result})
		})
		if _, e := guestExec(context.Background(), path, "probe", []string{"/bin/busybox", "true"}); e == nil {
			t.Fatal("accepted failed guest execution")
		}
	}
}
