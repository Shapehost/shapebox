//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// Only the pipe can reach this server. httptest supplies the same
// certificate used by the original isolated bootstrap listener.
type jointPipeListener struct {
	net.Listener
	pending chan net.Conn
}

func (l jointPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.pending:
		return c, nil
	default:
		return nil, net.ErrClosed
	}
}

type jointTLSRequest struct {
	w    http.ResponseWriter
	req  *http.Request
	raw  []byte
	done chan struct{}
}

// Keep SQL, nonce reservations and witness callbacks on the testing
// goroutine. The HTTP goroutine owns the response writer until handoff
// and cannot return until ServeHTTP and the final admission check finish.
func jointDirectTLS(t *testing.T, ctx context.Context, caPEM []byte, handler http.Handler, send, receive func(any), inspect func([]byte) bool) []byte {
	t.Helper()
	until, ok := ctx.Deadline()
	roots := x509.NewCertPool()
	if !ok || ctx.Err() != nil || !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("missing supervised TLS authority or deadline")
	}
	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	if clientEnd.SetDeadline(until) != nil {
		t.Fatal("missing relay deadline")
	}
	calls := make(chan jointTLSRequest)
	stop := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, teardownproof.MaxPairedChallengeBytes+1))
		if err != nil || len(raw) == 0 || len(raw) > teardownproof.MaxPairedChallengeBytes {
			refusePairedChallenge(w)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		call := jointTLSRequest{w, r, raw, make(chan struct{})}
		select {
		case calls <- call:
			<-call.done
		case <-stop:
		case <-ctx.Done():
		}
	}))
	pending := make(chan net.Conn, 1)
	pending <- serverEnd
	server.Listener = jointPipeListener{server.Listener, pending}
	server.Config.ReadTimeout = time.Until(until)
	server.Config.WriteTimeout = time.Until(until)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	defer close(stop)
	defer clientEnd.Close()
	// Drain concurrently so TLS handshake writes cannot deadlock with a
	// client flight. Bound queued output as well as cumulative traffic.
	output := make(chan jointtest.ServiceFrame, 4)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		defer close(output)
		for {
			buf := make([]byte, 16384)
			n, err := clientEnd.Read(buf)
			if n > 0 {
				select {
				case output <- jointtest.ServiceFrame{Data: buf[:n]}:
				case <-stop:
					return
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					select {
					case output <- jointtest.ServiceFrame{Done: true}:
					case <-stop:
					case <-ctx.Done():
					}
				}
				return
			}
		}
	}()
	var handled bool
	var inbound, outbound int
	for range 4096 {
		var frame jointtest.ServiceFrame
		receive(&frame)
		inbound += len(frame.Data)
		if frame.Done || len(frame.Data) > 16384 || inbound > 256<<10 || ctx.Err() != nil {
			t.Fatal("invalid TLS client frame")
		}
		if len(frame.Data) > 0 && !handled {
			if n, err := clientEnd.Write(frame.Data); err != nil || n != len(frame.Data) {
				t.Fatal("failed TLS client flight")
			}
		}
		var reply jointtest.ServiceFrame
		select {
		case call := <-calls:
			func() {
				defer close(call.done)
				if handled || !inspect(bytes.Clone(call.raw)) {
					t.Fatal("unexpected supervised request")
				}
				handler.ServeHTTP(call.w, call.req)
				handled = true
			}()
		case next, ok := <-output:
			if !ok {
				t.Fatal("TLS output interrupted")
			}
			reply = next
		case <-time.After(2 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("supervised server deadline")
		}
		outbound += len(reply.Data)
		if outbound > 256<<10 || ctx.Err() != nil {
			t.Fatal("invalid TLS server flight")
		}
		send(reply)
		if reply.Done {
			<-drained
			var ack jointtest.ServiceFrame
			receive(&ack)
			if !handled || !ack.Done || len(ack.Data) != ed25519.SignatureSize || ctx.Err() != nil {
				t.Fatal("missing client signature confirmation")
			}
			return ack.Data
		}
	}
	t.Fatal("too many supervised TLS rounds")
	return nil
}
