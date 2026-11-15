//go:build linux && (amd64 || arm64)

package guestdesktopbridge

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/androiddisplay"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"net"
	"sync"
	"time"
)

// RunAndroid exposes only the existing host-CID-filtered desktop vsock service.
// It creates no TCP listener and starts no Android container or host process.
func RunAndroid(ctx context.Context) error {
	start, cancel := context.WithTimeout(ctx, 15*time.Second)
	display, e := guestprotocol.NewAndroidDisplay(start)
	cancel()
	if e != nil {
		return e
	}
	agent, e := epoch()
	if e != nil {
		return e
	}
	provider := func(ctx context.Context) (guestdesktop.Epochs, error) {
		boot, displayEpoch, e := display.Binding(ctx)
		return guestdesktop.Epochs{GuestBootID: boot, AgentEpoch: agent, DesktopEpoch: displayEpoch}, e
	}
	bridge, e := New(ctx, provider)
	if e != nil {
		return e
	}
	bridge.policy = guestdesktop.AndroidPolicy()
	bridge.dialIdentity = func(run context.Context, id guestdesktop.Identity) (net.Conn, error) {
		if id.Policy != guestdesktop.AndroidPolicy() {
			return nil, guestdesktop.ErrInvalid
		}
		current, e := provider(run)
		if e != nil || current != id.Epochs {
			return nil, ErrUnavailable
		}
		client, server := net.Pipe()
		stream, cancel := context.WithCancel(run)
		done := make(chan struct{})
		go func() { defer close(done); _ = androiddisplay.Serve(stream, server, id.Mode, display) }()
		return &androidDisplayConn{Conn: client, cancel: cancel, done: done}, nil
	}
	listener, e := guestprotocol.ListenVSock(guestdesktop.VSockPort)
	if e != nil {
		return e
	}
	return bridge.Serve(ctx, listener)
}

type androidDisplayConn struct {
	net.Conn
	cancel context.CancelFunc
	done   <-chan struct{}
	once   sync.Once
	err    error
}

func (c *androidDisplayConn) Close() error {
	c.once.Do(func() { c.cancel(); c.err = c.Conn.Close(); <-c.done })
	return c.err
}
