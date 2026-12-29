package cleanupwire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestCleanupTransport(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cleanup-node"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	var calls atomic.Int32
	partial := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || !r.TLS.PeerCertificates[0].Equal(cert) {
			t.Error("unverified client or wrong protocol")
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" {
			t.Error("unexpected cleanup request")
		}
		if encoding := r.Header.Get("Accept-Encoding"); encoding != "" && encoding != "identity" {
			t.Error("transport negotiated compression")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		switch string(raw) {
		case `"cancel_body"`:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			partial <- struct{}{}
			<-r.Context().Done()
			return
		case `"truncated"`:
			// Even a complete JSON value fails if the HTTP body ends early.
			w.Header().Set("Content-Length", "3")
		case `"large_grant"`, `"large_progress"`, `"empty"`:
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			if string(raw) != `"empty"` {
				size := 1025
				if r.URL.Path == "/grant" {
					size = 4097
				}
				_, _ = w.Write(bytes.Repeat([]byte("x"), size))
			}
			return
		case `"see_other"`:
			// A 303 can switch to GET even when the POST cannot be replayed.
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(http.StatusSeeOther)
			return
		case `"redirect"`:
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		case `"compressed"`:
			w.Header().Set("Content-Encoding", "gzip")
		case `"duplicate_type"`:
			w.Header().Add("Content-Type", "application/json")
			w.Header().Add("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			return
		case `"wrong_type"`:
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			return
		case `"denied"`:
			w.WriteHeader(http.StatusForbidden)
			return
		case `"no_content"`:
			w.WriteHeader(http.StatusNoContent)
			return
		case `"grant"`, `"progress"`, `"report"`:
			if r.URL.Path != "/"+strings.Trim(string(raw), `"`) {
				t.Error("request path changed")
			}
			if r.URL.Path == "/report" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		case `"unexpected_content"`:
		default:
			t.Error("unexpected body or repeated redirect")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}}
	for _, origin := range []string{
		"", "https://", strings.Replace(server.URL, "https:", "http:", 1),
		strings.Replace(server.URL, "https://", "https://user@", 1),
		server.URL + "/base", server.URL + "?query", server.URL + "#fragment",
		"https://localhost:0", "https://localhost:65536", "https://localhost:",
	} {
		if _, err := New(origin, cfg); err == nil {
			t.Errorf("accepted origin %q", origin)
		}
	}
	for name, mutate := range map[string]func(*tls.Config){
		"no_roots":     func(c *tls.Config) { c.RootCAs = nil },
		"no_identity":  func(c *tls.Config) { c.Certificates = nil },
		"two_clients":  func(c *tls.Config) { c.Certificates = []tls.Certificate{c.Certificates[0], c.Certificates[0]} },
		"no_key":       func(c *tls.Config) { c.Certificates = []tls.Certificate{{Certificate: [][]byte{der}}} },
		"skip_verify":  func(c *tls.Config) { c.InsecureSkipVerify = true },
		"another_host": func(c *tls.Config) { c.ServerName = "another.invalid" },
	} {
		bad := cfg.Clone()
		mutate(bad)
		if _, err := New(server.URL, bad); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	client, err := New(server.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		path string
		size int
	}{
		{"/other", 2}, {"/grant?x", 2}, {"/grant/../report", 2}, {"//other", 2},
		{"/grant", 0}, {"/grant", 1025}, {"/progress", 1025}, {"/report", checkpoint.MaxDamageDiagnosisBytes + 1025},
	} {
		body, err := client.Post(t.Context(), tc.path, bytes.Repeat([]byte("x"), tc.size))
		if body != nil {
			body.Close()
		}
		if err == nil || body != nil || calls.Load() != 0 {
			t.Fatalf("invalid request escaped for %s size %d", tc.path, tc.size)
		}
	}
	t.Run("cancel_body", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			body, err := client.Post(ctx, "/progress", []byte(`"cancel_body"`))
			if body != nil {
				body.Close()
				err = errors.New("returned partial reply")
			}
			done <- err
		}()
		select {
		case <-partial:
			cancel()
		case err := <-done:
			t.Fatalf("returned before cancellation: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("server did not start response")
		}
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reading partial reply ignored cancellation")
		}
	})
	for _, tc := range []struct {
		name, path string
		ok         bool
	}{
		{"grant", "/grant", true}, {"progress", "/progress", true}, {"report", "/report", true},
		{"truncated", "/grant", false}, {"large_grant", "/grant", false}, {"large_progress", "/progress", false}, {"empty", "/grant", false},
		{"redirect", "/grant", false}, {"see_other", "/report", false}, {"compressed", "/progress", false}, {"wrong_type", "/grant", false},
		{"duplicate_type", "/progress", false}, {"denied", "/report", false}, {"no_content", "/grant", false}, {"unexpected_content", "/report", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			body, err := client.Post(t.Context(), tc.path, []byte(`"`+tc.name+`"`))
			if body != nil {
				defer body.Close()
			}
			if calls.Load() != before+1 {
				t.Fatal("expected exactly one request")
			}
			if !tc.ok {
				if err == nil || body != nil {
					t.Fatal("accepted invalid reply")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.path == "/report" {
				if body != nil {
					t.Fatal("unexpected report acknowledgement body")
				}
				return
			}
			if body == nil {
				t.Fatal("missing response body")
			}
			raw, err := io.ReadAll(body)
			if err != nil || string(raw) != "{}" {
				t.Fatal("unexpected response body", err)
			}
		})
	}
}
