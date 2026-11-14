package hostruntime

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDesktopLeaseClosesBlockedIOAndJoins(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &desktopConn{Conn: a, done: make(chan struct{}), wake: make(chan struct{}, 1), expiry: time.Now().Add(50 * time.Millisecond)}
	go c.watch(context.Background())
	read := make(chan struct{})
	go func() { defer close(read); c.Read(make([]byte, 1)) }()
	select {
	case <-c.done:
	case <-time.After(time.Second):
		t.Fatal("expired desktop remained")
	}
	select {
	case <-read:
	case <-time.After(time.Second):
		t.Fatal("read not joined")
	}
	if c.enter() {
		c.io.Done()
		t.Fatal("new IO after close")
	}
}
func TestDesktopLifecycleCancellationIndependentOfExec(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &desktopConn{Conn: a, done: make(chan struct{}), wake: make(chan struct{}, 1), expiry: time.Now().Add(time.Minute)}
	m := &PersistentManager{desktop: c}
	read := make(chan struct{})
	go func() { defer close(read); c.Read(make([]byte, 1)) }()
	if e := m.cancelGuestExec(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-read:
	case <-time.After(time.Second):
		t.Fatal("lifecycle did not join")
	}
	if m.desktop != nil {
		t.Fatal("desktop retained")
	}
}
