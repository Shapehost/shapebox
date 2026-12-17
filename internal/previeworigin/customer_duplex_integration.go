//go:build integration

package previeworigin

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// CustomerDuplexFixture exchanges markers on one dedicated stream. Call
// the returned assertion immediately after committing withdrawal.
func CustomerDuplexFixture(t *testing.T, project, origin string, generation int64, current func(context.Context, string, string, int64) bool) func() {
	t.Helper()
	var verify func()
	customerTLSFixture(t, project, origin, generation, current, func(server *customerConnection, client *tls.Conn, route customerRoute) {
		attachment, cancel := context.WithCancel(t.Context())
		guest, peer := net.Pipe()
		done := make(chan struct{})
		committed := make(chan struct{})
		var phase sync.RWMutex
		var exchanged bool
		var denied atomic.Bool
		server.listener.current = func(ctx context.Context, p, o string, g int64) bool {
			// Once both markers arrive, wait for the commit before starting
			// the next lookup. A writer lock alone could also deny a proof.
			phase.RLock()
			defer phase.RUnlock()
			if exchanged {
				select {
				case <-committed:
				case <-ctx.Done():
					return false
				}
			}
			ok := current(ctx, p, o, g)
			if exchanged && !ok && ctx.Err() == nil && attachment.Err() == nil && p == project && o == origin && g == generation {
				denied.Store(true)
			}
			return ok
		}
		authorized := func(ctx context.Context) bool { return ctx.Err() == nil }
		go func() {
			defer close(done)
			server.serveDedicated(attachment, route, authorized, cancel, guest)
		}()
		t.Cleanup(func() {
			cancel()
			peer.Close()
			guest.Close()
			client.NetConn().Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("duplex stream failed to join")
			}
		})
		deadline := time.Now().Add(5 * time.Second)
		if client.SetDeadline(deadline) != nil || peer.SetDeadline(deadline) != nil {
			t.Fatal("duplex endpoint deadlines")
		}
		exchange := func(src, dst net.Conn, marker string) {
			t.Helper()
			if n, err := io.WriteString(src, marker); err != nil || n != len(marker) {
				t.Fatalf("write %q: %d bytes, error %v", marker, n, err)
			}
			got := make([]byte, len(marker))
			if _, err := io.ReadFull(dst, got); err != nil || string(got) != marker {
				t.Fatalf("read %q: got %q, error %v", marker, got, err)
			}
		}
		exchange(client, peer, "duplex request")
		exchange(peer, client, "duplex response")
		// Drain any lookup that started during the exchange before
		// the caller can acquire the exclusive withdrawal lock.
		phase.Lock()
		exchanged = true
		phase.Unlock()
		verify = func() {
			t.Helper()
			close(committed)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("duplex stream survived withdrawal")
			}
			if !denied.Load() || !errors.Is(attachment.Err(), context.Canceled) {
				t.Fatalf("duplex proof refused=%v, attachment=%v", denied.Load(), attachment.Err())
			}
			for name, endpoint := range map[string]net.Conn{"client": client, "guest": peer} {
				if n, err := endpoint.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("withdrawn duplex %s read %d bytes, error %v", name, n, err)
				}
			}
		}
	})(true)
	return verify
}
