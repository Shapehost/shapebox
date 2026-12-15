package previewgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/publicsuffix"
)

func TestSEC08HTTP2RouteRetry(t *testing.T) {
	g, authority, a := testGateway(t)
	b, err := g.policy.RouteHost(strings.Repeat("c", 32), strings.Repeat("d", 32), "key")
	if err != nil {
		t.Fatal(err)
	}
	cert := previewCertificate(t, "*.preview.test")
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	// Observe what arrived on the wire, including the actual connection
	// used for each stream. Only the test harness sees these headers.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Peer", r.RemoteAddr)
		w.Header().Set("X-Test-Authority", r.Host)
		g.ServeHTTP(w, r)
	}))
	server.EnableHTTP2 = true
	server.TLS = TLSConfig(g.policy, StaticCertificate(cert))
	server.StartTLS()
	defer server.Close()

	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: tr, Jar: jar, Timeout: 5 * time.Second}
	bootstrap := func(sni, host, ticket string, status, calls int) string {
		t.Helper()
		req, err := http.NewRequest("POST", "https://"+sni+BootstrapPath, strings.NewReader("token=secret-ticket-"+ticket))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host // Override :authority independently of the connection target.
		req.Header.Set("Origin", g.policy.DashboardOrigin())
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if res.ProtoMajor != 2 || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 || len(res.TLS.VerifiedChains) == 0 || res.TLS.ServerName != sni || res.Header.Get("X-Test-Authority") != host {
			t.Fatal("expected verified HTTP/2 over TLS 1.3 with the requested SNI and authority")
		}
		if res.StatusCode != status {
			t.Fatalf("status %d, want %d", res.StatusCode, status)
		}
		if status == 421 && (string(body) != "invalid preview host\n" || len(res.Header.Values("Set-Cookie")) != 0) {
			t.Fatal("expected fixed refusal without cookies")
		}
		if attached, consumed, _ := authority.counts(); attached != 0 || consumed != calls {
			t.Fatalf("attachments %d, ticket calls %d, want 0 and %d", attached, consumed, calls)
		}
		return res.Header.Get("X-Test-Peer")
	}

	first := bootstrap(a, a, "a", 200, 1)
	if peer := bootstrap(a, b, "b", 421, 1); first == "" || peer != first {
		t.Fatal("second stream did not use the first connection")
	}
	if peer := bootstrap(b, b, "b", 200, 2); peer == "" || peer == first {
		t.Fatal("retry did not use a fresh connection")
	}
	for host, want := range map[string]string{a: "secret-cookie-a", b: "secret-cookie-b", "preview.test": "", "control.test": ""} {
		cookies := jar.Cookies(&url.URL{Scheme: "https", Host: host, Path: "/"})
		if want == "" {
			if len(cookies) != 0 {
				t.Errorf("unexpected cookie on %s", host)
			}
		} else if len(cookies) != 1 || cookies[0].Name != CookieName || cookies[0].Value != want {
			t.Errorf("expected only the matching preview cookie on %s", host)
		}
	}
}
