//go:build linux

package hostruntime

import (
	"bufio"
	"context"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestGuestExecOwnedTransportCancellationClosesConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vsock")
	listener, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	received := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		if _, e = reader.ReadString('\n'); e != nil {
			return
		}
		conn.Write([]byte("OK 1024\n"))
		var request guestprotocol.Request
		if guestprotocol.ReadFrame(reader, &request) != nil {
			return
		}
		close(received)
		var b [1]byte
		conn.Read(b[:])
		close(closed)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	session := &persistentSession{vsock: path}
	go func() {
		_, e := session.Exec(ctx, guestprotocol.Request{Version: 1, ID: testID, Op: "exec"})
		done <- e
	}()
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("owned transport did not send")
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled transport succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("transport cancellation blocked")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("owned socket remained open")
	}
}
