// Package noderelaytest holds test support for the node relay brokers. It is
// imported only by tests.
package noderelaytest

import (
	"net"
	"sync"
	"sync/atomic"
)

// PausingListener wraps a server listener. After Pause, the next Write on any
// accepted connection sends its bytes to the peer, signals Sent and then
// blocks until Resume: the window in which a request frame has reached the
// node but the broker's write has not returned.
type PausingListener struct {
	net.Listener
	Sent    chan struct{}
	armed   atomic.Bool
	release chan struct{}
	once    sync.Once
}

// Wrap returns l with a pausable write. Resume must be called (a test cleanup
// is enough) so a paused writer never outlives the test.
func Wrap(l net.Listener) *PausingListener {
	return &PausingListener{Listener: l, Sent: make(chan struct{}, 1), release: make(chan struct{})}
}

// Pause arms the next Write.
func (l *PausingListener) Pause() { l.armed.Store(true) }

// Resume releases the paused Write and every later armed one.
func (l *PausingListener) Resume() { l.once.Do(func() { close(l.release) }) }

func (l *PausingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &pausingConn{Conn: c, l: l}, nil
}

type pausingConn struct {
	net.Conn
	l *PausingListener
}

func (c *pausingConn) Write(b []byte) (int, error) {
	if !c.l.armed.CompareAndSwap(true, false) {
		return c.Conn.Write(b)
	}
	n, e := c.Conn.Write(b)
	c.l.Sent <- struct{}{}
	<-c.l.release
	return n, e
}
