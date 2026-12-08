package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
	"net"
	"testing"
	"time"
)

func TestFileStreamLifecycleCancelsControlAndJoinsBlockedBytes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	call := &fileStreamCall{cancel: cancel, done: make(chan struct{})}
	go func() { <-ctx.Done(); close(call.done) }()
	a, b := net.Pipe()
	defer b.Close()
	stream := &fileStreamConn{desktopConn: &desktopConn{Conn: a, done: make(chan struct{}), wake: make(chan struct{}, 1)}}
	m := &PersistentManager{fileStreamCall: call, fileStream: stream}
	read := make(chan struct{})
	go func() { defer close(read); stream.Read(make([]byte, 1)) }()
	if e := m.cancelGuestExec(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-read:
	case <-time.After(time.Second):
		t.Fatal("stream read not joined")
	}
	if m.fileStream != nil || m.fileStreamCall != nil || m.execActive != nil {
		t.Fatal("lifecycle state retained or exec activity borrowed")
	}
}

type streamDialer struct{ conn net.Conn }

func (d streamDialer) FileStreamDial(context.Context) (net.Conn, error) { return d.conn, nil }
func TestFileStreamExchangeCancellationClosesBlockedHandshake(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	seen := make(chan struct{})
	go func() { var q guestfilestreambridge.Request; guestfilestream.ReadMetadata(server, &q); close(seen) }()
	done := make(chan error, 1)
	go func() {
		_, _, e := fileStreamExchange(ctx, streamDialer{client}, guestfilestreambridge.Request{})
		done <- e
	}()
	<-seen
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled handshake accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("handshake callback failed to join")
	}
}
