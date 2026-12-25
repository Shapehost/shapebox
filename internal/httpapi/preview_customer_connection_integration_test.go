//go:build integration

package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previewgateway"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func customerGatewayConnection(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host string) *tls.Conn {
	t.Helper()
	material, leaf := customerHandshakeCertificates(t)
	defer clear(material.KeyPEM)
	addr := startCustomerGateway(t, ctx, gateway, material)
	return dialCustomerGateway(t, ctx, addr, host, material, leaf)
}

func startCustomerGateway(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, material previeworigin.CustomerCertificates) string {
	t.Helper()
	return serveCustomerGateway(t, ctx, gateway, material, gateway)
}

func serveCustomerGateway(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, material previeworigin.CustomerCertificates, handler http.Handler) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	listener, err := gateway.CustomerListener(ctx, server.Listener, material)
	if err != nil || listener == nil {
		server.Listener.Close()
		t.Fatal("customer gateway listener", err)
	}
	server.Listener = listener
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.Start()
	t.Cleanup(server.Close)
	return listener.Addr().String()
}

func dialCustomerGateway(t *testing.T, ctx context.Context, addr, host string, material previeworigin.CustomerCertificates, leaf []byte) *tls.Conn {
	t.Helper()
	dialer := tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: material.Roots, MinVersion: tls.VersionTLS13}}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	verified := conn.(*tls.Conn)
	state := verified.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.DidResume || len(state.VerifiedChains) == 0 || !bytes.Equal(state.VerifiedChains[0][0].Raw, leaf) {
		t.Fatal("wrong customer gateway TLS identity")
	}
	return verified
}

// Keep both an accepted, unfinished handshake and an idle HTTP connection
// open. Neither peer may rely on a new request to discover the cutoff.
func verifyCustomerCutoff(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host string) {
	t.Helper()
	material, leaf := customerHandshakeCertificates(t)
	defer clear(material.KeyPEM)
	material.End = time.Now().Add(2 * time.Second)
	deadline := material.End.Add(2 * time.Second)
	probe, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	addr := startCustomerGateway(t, ctx, gateway, material)

	// Establish this connection first so accepting the subsequent TLS
	// client requires the listener to have accepted the partial one.
	var dialer net.Dialer
	partial, err := dialer.DialContext(probe, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer partial.Close()
	if err := partial.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	// TLS handshake record header and the first byte of a ClientHello.
	if _, err := partial.Write([]byte{22, 3, 1, 0, 100, 1}); err != nil {
		t.Fatal(err)
	}
	conn := dialCustomerGateway(t, probe, addr, host, material, leaf)
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	reader := idleCustomerConnection(t, probe, conn, host, material)

	closed := make(chan bool, 2)
	for _, peer := range []io.Reader{reader, partial} {
		go func() {
			var b [1]byte
			n, err := peer.Read(b[:])
			closed <- n == 0 && err == io.EOF && !time.Now().Before(material.End)
		}()
	}
	for range 2 {
		select {
		case ok := <-closed:
			if !ok {
				t.Fatal("expected peer EOF at customer certificate cutoff")
			}
		case <-probe.Done():
			t.Fatal("customer cutoff did not close both peers", probe.Err())
		}
	}
	verifyCustomerListenerClosed(t, probe, addr)
}

func verifyCustomerListenerClosed(t *testing.T, probe context.Context, addr string) {
	t.Helper()
	var dialer net.Dialer
	next, err := dialer.DialContext(probe, "tcp", addr)
	if err == nil {
		next.Close()
		t.Fatal("customer listener accepted a new dial after cutoff")
	}
	if probe.Err() != nil || !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal("expected connection refusal after customer cutoff", err)
	}
}

// Hold a single verified HTTP/1.1 connection across withdrawal. Writing each
// request directly to the same TLS socket prevents a transparent retry.
func customerBootstrapConnection(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host, origin string) func(string, string, int) {
	t.Helper()
	conn := customerGatewayConnection(t, ctx, gateway, host)
	reader := bufio.NewReader(conn)
	return func(ticket, authority string, want int) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
			deadline = end
		}
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		body := url.Values{"token": {ticket}}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+authority+":8443"+previewgateway.BootstrapPath, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		if err := req.Write(conn); err != nil {
			t.Fatal("write bootstrap", err)
		}
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			t.Fatal("read bootstrap", err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
		if err != nil || len(data) > 4096 || bytes.Contains(data, []byte(ticket)) {
			t.Fatal("invalid bootstrap body", err)
		}
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("bootstrap status %d, want %d with no-store", resp.StatusCode, want)
		}
		fields := resp.Header.Values("Set-Cookie")
		if want != http.StatusOK {
			if len(fields) != 0 {
				t.Fatal("refusal set a cookie")
			}
			return
		}
		cookies := resp.Cookies()
		if len(fields) != 1 || len(cookies) != 1 {
			t.Fatal("expected one customer session cookie")
		}
		cookie := cookies[0]
		if cookie.Name != previewgateway.CookieName || cookie.Value == "" || cookie.Value == ticket ||
			cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode ||
			bytes.Contains(data, []byte(cookie.Value)) {
			t.Fatal("unsafe TLS bootstrap cookie")
		}
	}
}

func customerStreamWithdrawal(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host string, cookie *http.Cookie, listenerOnly bool, interrupt func()) {
	t.Helper()
	lifetime, stop := context.WithCancel(ctx)
	defer stop()
	material, leaf := customerHandshakeCertificates(t)
	defer clear(material.KeyPEM)
	// Closing the listener can truncate the client before the handler has
	// finished the node close exchange and released the attachment.
	finished := make(chan struct{})
	addr := serveCustomerGateway(t, lifetime, gateway, material, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		gateway.ServeHTTP(w, r)
	}))
	conn := dialCustomerGateway(t, ctx, addr, host, material, leaf)
	origin := "https://" + host + ":8443"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal("write stream request", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal("read stream response", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal("stream status", resp.StatusCode)
	}
	const ready = "ready\n"
	prefix := make([]byte, len(ready))
	if _, err := io.ReadFull(resp.Body, prefix); err != nil || string(prefix) != ready {
		t.Fatal("missing stream readiness prefix", err)
	}

	// Require a live, blocked read before withdrawing. A guest that already
	// closed after the prefix must not count as a successful interruption.
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		var next [1]byte
		n, err := io.ReadFull(resp.Body, next[:])
		done <- result{n, err}
	}()
	select {
	case <-done:
		t.Fatal("stream ended or advanced before withdrawal")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(750 * time.Millisecond): // span a full gateway authority check interval
	}

	start := time.Now()
	deadline := start.Add(4 * time.Second)
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	interrupt()
	if listenerOnly {
		stop()
	}
	got := <-done
	if ctx.Err() != nil || time.Now().After(deadline) || got.n != 0 || got.err != io.ErrUnexpectedEOF {
		t.Fatalf("expected immediate stream truncation after withdrawal, got %d bytes, error %v, context %v", got.n, got.err, ctx.Err())
	}
	if listenerOnly {
		verifyCustomerListenerClosed(t, ctx, addr)
	}
	t.Log("withdrawal and confirmed client truncation", time.Since(start))
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("gateway handler did not finish before fixture cancellation")
	}
}

func idleCustomerConnection(t *testing.T, probe context.Context, conn *tls.Conn, host string, material previeworigin.CustomerCertificates) *bufio.Reader {
	t.Helper()
	req, err := http.NewRequestWithContext(probe, http.MethodGet, "https://"+host+":8443/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusUnauthorized || resp.Close || !time.Now().Before(material.End) {
		t.Fatal("expected a live gateway refusing an anonymous request before cutoff")
	}

	return reader
}
