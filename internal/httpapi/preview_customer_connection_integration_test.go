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

// Hold a single verified HTTP/1.1 connection across withdrawal. Writing each
// request directly to the same TLS socket prevents a transparent retry.
func customerBootstrapConnection(t *testing.T, ctx context.Context, gateway *previewgateway.Gateway, host, origin string) func(string, string, int) {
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
	state := conn.(*tls.Conn).ConnectionState()
	if state.Version != tls.VersionTLS13 || state.DidResume || len(state.VerifiedChains) == 0 || !bytes.Equal(state.VerifiedChains[0][0].Raw, leaf) {
		t.Fatal("wrong customer gateway TLS identity")
	}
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
