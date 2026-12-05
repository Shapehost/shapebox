package snapshotstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

type countingConn struct {
	net.Conn
	written, read *atomic.Int64
}

func (c countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}
func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// countTraffic counts every byte the store's transport writes and reads on
// connections dialed from now on (idle connections are closed first); restore
// puts the original dialer back. Call both only while no request is in flight.
func countTraffic(s *Store) (written, read *atomic.Int64, restore func()) {
	written, read = &atomic.Int64{}, &atomic.Int64{}
	dial := s.transport.DialContext
	restore = func() {
		s.transport.DialContext = dial
		s.transport.CloseIdleConnections()
	}
	s.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return countingConn{Conn: conn, written: written, read: read}, nil
	}
	s.transport.CloseIdleConnections()
	return written, read, restore
}

// SNP-57: a chunk PUT the provider refuses before reading the body (412 for an
// object that exists, 403, a quota) must not upload the body. The store waits
// for 100 Continue on large PUTs, so a refusal costs only the request headers.
func TestLargePutRefusedBeforeBodyUploadsNoBody(t *testing.T) {
	body := make([]byte, snapshotexport.ChunkBytes)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	for _, refusal := range []struct {
		status int
		code   string
		want   error
	}{{412, "PreconditionFailed", snapshotpublication.ErrConflict}, {403, "AccessDenied", ErrUnavailable}, {507, "InsufficientStorage", ErrUnavailable}} {
		t.Run(refusal.code, func(t *testing.T) {
			var expect atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expect.Store(r.Header.Get("Expect"))
				// Answer after a pause and without reading the body: a client
				// that does not wait for 100 Continue has streamed it by now.
				time.Sleep(200 * time.Millisecond)
				errorXML(w, refusal.status, refusal.code)
			}))
			defer server.Close()
			store, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			written, _, _ := countTraffic(store)
			err = store.PutIfAbsent(context.Background(), key(body), bytes.NewReader(body), int64(len(body)))
			if !errors.Is(err, refusal.want) {
				t.Fatal("refused PUT", err)
			}
			if got, _ := expect.Load().(string); got != "100-continue" {
				t.Fatalf("PUT of %d bytes sent Expect %q", len(body), got)
			}
			t.Logf("SNP57 refused %d-byte PUT (%d): client wrote %d bytes", len(body), refusal.status, written.Load())
			if written.Load() > 64<<10 {
				t.Fatalf("refused PUT uploaded %d bytes; the %d-byte body must not be sent", written.Load(), len(body))
			}
		})
	}
}

// A provider that accepts the PUT gets the whole body after 100 Continue (the
// Go server sends it when the handler reads), and one that ignores Expect
// still receives it after ExpectContinueTimeout.
func TestLargePutBodyDeliveredWithAndWithoutContinue(t *testing.T) {
	body := make([]byte, 3<<20)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"continue", "ignores-expect"} {
		t.Run(mode, func(t *testing.T) {
			var received atomic.Int64
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n, _ := io.Copy(io.Discard, r.Body)
				received.Store(n)
				w.WriteHeader(200)
			})
			server := httptest.NewUnstartedServer(handler)
			if mode == "ignores-expect" {
				// Strip Expect before net/http sees it, so it never sends
				// 100 Continue: the client must fall back to its timeout.
				server.Listener = expectStrippingListener{server.Listener}
			}
			server.Start()
			defer server.Close()
			store, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			start := time.Now()
			if err = store.PutIfAbsent(context.Background(), key(body), bytes.NewReader(body), int64(len(body))); err != nil {
				t.Fatal(err)
			}
			if received.Load() != int64(len(body)) {
				t.Fatal("body bytes received", received.Load())
			}
			if mode == "ignores-expect" && time.Since(start) < 500*time.Millisecond {
				t.Fatal("client did not wait for 100 Continue", time.Since(start))
			}
			// The wait is bounded: a provider that never answers 100 costs
			// about ExpectContinueTimeout (1 s), not a stalled PUT.
			if elapsed := time.Since(start); elapsed > expectContinueTimeout+4*time.Second {
				t.Fatal("PUT to a provider ignoring Expect stalled", elapsed)
			}
		})
	}
}

// expectStrippingListener rewrites the request's Expect header name on the
// wire, so the server treats it as an ordinary header and never answers 100.
type expectStrippingListener struct{ net.Listener }

func (l expectStrippingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &expectStrippingConn{Conn: conn}, nil
}

type expectStrippingConn struct {
	net.Conn
	tail []byte
}

func (c *expectStrippingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// "Expect:" -> "Xxpect:" (same length). Headers arrive in the first read
	// of each request on a fresh loopback connection; keep a short tail so a
	// split header name is still caught.
	joined := append(c.tail, p[:n]...)
	for i := 0; i+7 <= len(joined); i++ {
		if string(joined[i:i+7]) == "Expect:" {
			at := i - len(c.tail)
			if at >= 0 {
				p[at] = 'X'
			}
		}
	}
	if len(joined) > 6 {
		c.tail = append([]byte(nil), joined[len(joined)-6:]...)
	} else {
		c.tail = append([]byte(nil), joined...)
	}
	return n, err
}

// The transport marks an Expect request HTTP/1.1 on a copy: a RoundTripper
// must not modify the caller's request. Requests without Expect pass as is.
func TestExpectRequestMarkedHTTP11OnACopy(t *testing.T) {
	for _, expect := range []string{"100-continue", ""} {
		var seen *http.Request
		transport := boundedResponseTransport{next: responseTransportFunc(func(r *http.Request) (*http.Response, error) {
			seen = r
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
		})}
		request, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:1/bucket/key", bytes.NewReader([]byte("x")))
		if err != nil {
			t.Fatal(err)
		}
		request.Proto, request.ProtoMajor, request.ProtoMinor = "", 0, 0 // as smithy builds it
		if expect != "" {
			request.Header.Set("Expect", expect)
		}
		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if request.ProtoMajor != 0 || request.Proto != "" {
			t.Fatal("caller's request modified", request.Proto)
		}
		if expect != "" && (seen == request || !seen.ProtoAtLeast(1, 1)) {
			t.Fatal("Expect request not sent as HTTP/1.1 on a copy", seen.Proto)
		}
		if expect == "" && seen != request {
			t.Fatal("request without Expect copied")
		}
	}
}
