package nodeclient

import (
	"context"
	"net"
	"net/http"
	"sync"
)

// RelayTrafficObserver is told about the network connections a relay opens
// to the control plane (control tunnels and per-stream data connections) and
// the bytes they carry on the wire, TLS and WebSocket framing included
// (OPS-10). Relay is one of the Relay* kinds; nothing else is passed: no
// session, machine, project or address. Both functions must be cheap and
// non-blocking; either may be nil.
type RelayTrafficObserver struct {
	// Bytes reports bytes received from and sent to the control plane.
	Bytes func(relay string, received, sent int)
	// Connections reports an opened (+1) or closed (-1) connection.
	Connections func(relay string, delta int)
}

var relayTraffic struct {
	sync.RWMutex
	o RelayTrafficObserver
}

// SetRelayTrafficObserver installs a process-wide relay traffic observer.
// Relay connections dialed before the call are not counted.
func SetRelayTrafficObserver(o RelayTrafficObserver) {
	relayTraffic.Lock()
	relayTraffic.o = o
	relayTraffic.Unlock()
}

// countRelayTraffic makes transport count the connections it dials for
// relay. Without an observer the transport is left unchanged.
func countRelayTraffic(transport *http.Transport, relay string) {
	relayTraffic.RLock()
	o := relayTraffic.o
	relayTraffic.RUnlock()
	if transport == nil || (o.Bytes == nil && o.Connections == nil) {
		return
	}
	var dialer net.Dialer
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if o.Connections != nil {
			o.Connections(relay, 1)
		}
		return &countedConn{Conn: conn, relay: relay, o: o}, nil
	}
}

type countedConn struct {
	net.Conn
	relay string
	o     RelayTrafficObserver
	once  sync.Once
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.o.Bytes != nil {
		c.o.Bytes(c.relay, n, 0)
	}
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.o.Bytes != nil {
		c.o.Bytes(c.relay, 0, n)
	}
	return n, err
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.o.Connections != nil {
			c.o.Connections(c.relay, -1)
		}
	})
	return err
}
