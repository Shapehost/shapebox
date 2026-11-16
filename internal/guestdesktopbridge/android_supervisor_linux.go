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
	bridge.policyCheck = func(ctx context.Context, p guestdesktop.Policy) bool {
		current, e := display.Policy(ctx)
		return e == nil && current == p
	}
	bridge.dialIdentity = func(run context.Context, id guestdesktop.Identity) (net.Conn, error) {
		if !id.Policy.IsAndroid() {
			return nil, guestdesktop.ErrInvalid
		}
		current, e := provider(run)
		if e != nil || current != id.Epochs {
			return nil, ErrUnavailable
		}
		snapshot, e := display.Snapshot(run, id)
		if e != nil {
			return nil, e
		}
		client, server := net.Pipe()
		stream, cancel := context.WithCancel(run)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = androiddisplay.ServePolicy(stream, server, id.Mode, snapshot, id.Policy)
		}()
		go func() {
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stream.Done():
					return
				case <-done:
					return
				case <-ticker.C:
					current, e := provider(stream)
					if e != nil || current != id.Epochs {
						cancel()
						return
					}
				}
			}
		}()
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
