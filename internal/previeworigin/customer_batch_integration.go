//go:build integration

package previeworigin

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// CustomerBatchFixture delivers a guest marker on a dedicated TLS connection.
// Call the returned assertion after committing withdrawal of the binding.
// Keep the attachment authorized independently to isolate proof refusal.
func CustomerBatchFixture(t *testing.T, project, origin string, generation int64, current func(context.Context, string, string, int64) bool) func() {
	t.Helper()
	var verify func()
	customerTLSFixture(t, project, origin, generation, current, func(server *customerConnection, client *tls.Conn, route customerRoute) {
		attachment, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		authorized := func(ctx context.Context) bool { return ctx.Err() == nil }
		exchange := func(marker string, allow bool) {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			if client.SetDeadline(deadline) != nil || server.conn.SetDeadline(deadline) != nil {
				t.Fatal("batch deadline")
			}
			guest := strings.NewReader(marker)
			observed := false
			server.listener.current = func(ctx context.Context, p, o string, g int64) bool {
				ok := current(ctx, p, o, g)
				// Neither the handshake nor a late check after cancellation
				// proves that the queued bytes were checked before delivery.
				if guest.Len() == 0 && ctx.Err() == nil && attachment.Err() == nil && p == project && o == origin && g == generation && ok == allow {
					observed = true
				}
				return ok
			}
			got := make([]byte, len(marker))
			type result struct {
				n   int
				err error
			}
			done := make(chan result, 1)
			go func() {
				n, err := io.ReadFull(client, got)
				done <- result{n, err}
			}()
			n, err := server.forwardBatch(attachment, route, authorized, cancel, guest)
			read := <-done
			if !observed {
				t.Fatalf("no matching live proof decision after guest read (want allowed=%v)", allow)
			}
			if allow {
				if n != len(marker) || err != nil || read.err != nil || string(got) != marker || attachment.Err() != nil {
					t.Fatalf("first batch: wrote %d (%v), read %d (%v), attachment %v", n, err, read.n, read.err, attachment.Err())
				}
				return
			}
			if n != 0 || !errors.Is(err, ErrInvalid) || !errors.Is(attachment.Err(), context.Canceled) {
				t.Fatalf("withdrawn batch: wrote %d (%v), attachment %v", n, err, attachment.Err())
			}
			if read.n != 0 || !errors.Is(read.err, io.EOF) {
				t.Fatalf("withdrawn client read %d bytes, error %v", read.n, read.err)
			}
		}
		exchange("before withdrawal", true)
		verify = func() {
			t.Helper()
			exchange("after withdrawal", false)
		}
	})(true)
	return verify
}

// CustomerRequestBatchFixture uses a second connection so closing a response
// stream cannot mask delivery of a withdrawn request to the guest.
func CustomerRequestBatchFixture(t *testing.T, project, origin string, generation int64, current func(context.Context, string, string, int64) bool) func() {
	t.Helper()
	var verify func()
	customerTLSFixture(t, project, origin, generation, current, func(server *customerConnection, client *tls.Conn, route customerRoute) {
		attachment, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		authorized := func(ctx context.Context) bool { return ctx.Err() == nil }
		exchange := func(marker string, allow bool) {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			if client.SetDeadline(deadline) != nil || server.conn.SetDeadline(deadline) != nil {
				t.Fatal("request batch deadline")
			}
			var guest strings.Builder
			observed := false
			server.listener.current = func(ctx context.Context, p, o string, g int64) bool {
				ok := current(ctx, p, o, g)
				if guest.Len() == 0 && ctx.Err() == nil && attachment.Err() == nil && p == project && o == origin && g == generation && ok == allow {
					observed = true
				}
				return ok
			}
			// A complete write on the unbuffered pipe proves even the
			// rejected marker reached the gateway before it closed.
			sent := make(chan error, 1)
			go func() {
				n, err := client.Write([]byte(marker))
				if err == nil && n != len(marker) {
					err = io.ErrShortWrite
				}
				sent <- err
			}()
			n, err := server.forwardRequestBatch(attachment, route, authorized, cancel, &guest)
			if sendErr := <-sent; sendErr != nil {
				t.Fatal("request marker did not reach gateway", sendErr)
			}
			if !observed {
				t.Fatalf("no matching live proof decision before guest write (want allowed=%v)", allow)
			}
			if allow {
				if n != len(marker) || err != nil || guest.String() != marker || attachment.Err() != nil {
					t.Fatalf("first request: wrote %d (%v), guest received %d, attachment %v", n, err, guest.Len(), attachment.Err())
				}
				return
			}
			if n != 0 || guest.Len() != 0 || !errors.Is(err, ErrInvalid) || !errors.Is(attachment.Err(), context.Canceled) {
				t.Fatalf("withdrawn request: wrote %d (%v), guest received %d, attachment %v", n, err, guest.Len(), attachment.Err())
			}
			if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("withdrawn request client read %d bytes, error %v", n, err)
			}
		}
		exchange("request before withdrawal", true)
		verify = func() {
			t.Helper()
			exchange("request after withdrawal", false)
		}
	})(true)
	return verify
}
