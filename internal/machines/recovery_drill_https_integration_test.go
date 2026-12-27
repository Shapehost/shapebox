//go:build integration

package machines

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

const drillAPIHost = "restored.dr.test:9443"

// Keep the restored origin for Host and TLS verification. The probe never
// needs DNS, proxy settings, authentication or either database credential.
func probeDrillAPI(ctx context.Context, address string, cert []byte) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return errors.New("invalid drill server certificate")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8192,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for _, probe := range []struct{ path, body string }{
		{"/healthz", "{\"status\":\"serving\"}\n"},
		{"/readyz", "{\"status\":\"ready\"}\n"},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+drillAPIHost+probe.path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(probe.body)+1)))
		closeErr := resp.Body.Close()
		types := resp.Header.Values("Content-Type")
		if err != nil || closeErr != nil || resp.StatusCode != http.StatusOK ||
			len(types) != 1 || types[0] != "application/json" || string(body) != probe.body {
			return errors.New("unexpected restored response for " + probe.path)
		}
	}
	return nil
}

func TestRecoveryDrillHTTPS(t *testing.T) {
	if os.Getenv("SHAPEBOX_DR_PROBE") != "1" {
		t.Skip("only inside the disposable recovery runner")
	}
	cert, err := os.ReadFile("/drill/target/tls.crt")
	if err != nil {
		t.Fatal(err)
	}
	if err := probeDrillAPI(t.Context(), "127.0.0.1:9443", cert); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryDrillHTTPSRefusals(t *testing.T) {
	cert, key := selfSignedTLS(t, "restored.dr.test")
	wrong, _ := selfSignedTLS(t, "restored.dr.test")
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "wrong trust", "unhealthy", "redirect", "unready", "malformed", "media type"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != drillAPIHost || r.TLS.ServerName != "restored.dr.test" || r.Method != http.MethodGet {
					t.Error("incorrect HTTPS request binding")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/healthz":
					if mode == "unhealthy" {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					io.WriteString(w, "{\"status\":\"serving\"}\n")
					return
				case "/readyz":
					switch mode {
					case "redirect":
						http.Redirect(w, r, "/other", http.StatusFound)
						return
					case "unready":
						w.WriteHeader(http.StatusServiceUnavailable)
					case "malformed":
						io.WriteString(w, "{\"status\":\"failed\",\"status\":\"ready\"}\n")
						return
					case "media type":
						w.Header().Set("Content-Type", "text/plain")
					}
				case "/other": // A client following the redirect would accept this response.
				default:
					t.Error("unexpected probe path")
				}
				io.WriteString(w, "{\"status\":\"ready\"}\n")
			}))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
			server.StartTLS()
			defer server.Close()
			trust := cert
			if mode == "wrong trust" {
				trust = wrong
			}
			if err := probeDrillAPI(t.Context(), server.Listener.Addr().String(), trust); (err == nil) != (mode == "valid") {
				t.Fatalf("unexpected probe result: %v", err)
			}
		})
	}
}
