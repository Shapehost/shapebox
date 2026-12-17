//go:build integration

package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previewgateway"
)

func customerGatewayConnection(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host string) *tls.Conn {
	t.Helper()
	material, leaf := customerHandshakeCertificates(t)
	defer clear(material.KeyPEM)
	config, err := gateway.CustomerTLSConfig(ctx, material)
	if err != nil || config == nil {
		t.Fatal("customer gateway TLS configuration", err)
	}
	server := httptest.NewUnstartedServer(gateway)
	// StartTLS would add a default localhost certificate.
	server.Listener = tls.NewListener(server.Listener, config)
	server.Start()
	t.Cleanup(server.Close)

	dialer := tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: material.Roots, MinVersion: tls.VersionTLS13}}
	conn, err := dialer.DialContext(ctx, "tcp", server.Listener.Addr().String())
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

func customerStreamWithdrawal(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host string, cookie *http.Cookie, withdraw func()) {
	t.Helper()
	conn := customerGatewayConnection(t, ctx, gateway, host)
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
	withdraw()
	got := <-done
	if ctx.Err() != nil || time.Now().After(deadline) || got.n != 0 || got.err != io.ErrUnexpectedEOF {
		t.Fatalf("expected immediate stream truncation after withdrawal, got %d bytes, error %v, context %v", got.n, got.err, ctx.Err())
	}
	t.Log("withdrawal and confirmed client truncation", time.Since(start))
}
