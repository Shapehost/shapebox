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
	return customerDuplexFixture(t, fixtureRoute(project, generation), origin, current, func(ctx context.Context) bool { return ctx.Err() == nil }, true)
}

// CustomerAttachmentFixture revokes the SQL authority only after a request
// and response crossed the dedicated stream. Require a live refusal from
// the expected verifier before accepting closure of either endpoint.
func CustomerAttachmentFixture(t *testing.T, project, origin, machine, key string, generation int64, expires time.Time, current func(context.Context, string, string, int64) bool, authorized func(context.Context) bool, revoke func(), proofRefusal bool) {
	t.Helper()
	route := customerRoute{project: project, machine: machine, key: key, generation: generation, expires: expires}
	verify := customerDuplexFixture(t, route, origin, current, authorized, proofRefusal)
	revoke()
	verify()
}

func customerDuplexFixture(t *testing.T, route customerRoute, origin string, current func(context.Context, string, string, int64) bool, authorized func(context.Context) bool, proofRefusal bool) func() {
	t.Helper()
	var verify func()
	customerRouteTLSFixture(t, route, origin, current, func(server *customerConnection, client *tls.Conn, route customerRoute) {
		attachment, cancel := context.WithCancel(t.Context())
		guest, peer := net.Pipe()
		done := make(chan struct{})
		committed := make(chan struct{})
		var phase sync.Mutex
		var active sync.WaitGroup
		var exchanged bool
		var proofDenied, attachmentDenied atomic.Bool
		check := func(ctx context.Context, lookup func() bool, denied *atomic.Bool) bool {
			// Admit lookups under the phase lock, but never hold it over SQL.
			phase.Lock()
			after := exchanged
			if !after {
				active.Add(1)
			}
			phase.Unlock()
			if !after {
				defer active.Done()
				return lookup()
			}
			select {
			case <-committed:
			case <-ctx.Done():
				return false
			}
			if ctx.Err() != nil || attachment.Err() != nil {
				return false
			}
			ok := lookup()
			deadline, bounded := ctx.Deadline()
			if !ok && bounded && time.Now().Before(deadline) && ctx.Err() == nil && attachment.Err() == nil {
				denied.Store(true)
			}
			return ok
		}
		server.listener.current = func(ctx context.Context, p, o string, g int64) bool {
			if p != route.project || o != origin || g != route.generation {
				return false
			}
			return check(ctx, func() bool { return current(ctx, p, o, g) }, &proofDenied)
		}
		allow := func(ctx context.Context) bool {
			return check(ctx, func() bool { return authorized(ctx) }, &attachmentDenied)
		}
		go func() {
			defer close(done)
			server.serveDedicated(attachment, route, allow, cancel, guest)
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
		active.Wait()
		if attachment.Err() != nil {
			t.Fatal("duplex closed before withdrawal")
		}
		verify = func() {
			t.Helper()
			close(committed)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("duplex stream survived withdrawal")
			}
			wantAttachmentRefusal := !proofRefusal
			if proofDenied.Load() != proofRefusal || attachmentDenied.Load() != wantAttachmentRefusal || !errors.Is(attachment.Err(), context.Canceled) {
				t.Fatalf("duplex refusal: proof=%v (want %v), authorization=%v, attachment=%v", proofDenied.Load(), proofRefusal, attachmentDenied.Load(), attachment.Err())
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
