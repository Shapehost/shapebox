//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/previewgateway"
)

func TestCustomerPreviewBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_CUSTOMER_BROWSER") != "1" {
		t.Skip("set SHAPEBOX_CUSTOMER_BROWSER=1 to run Chromium")
	}
	cfg, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil || !oidcBrowserDatabaseAllowed(cfg) {
		t.Fatal("isolated loopback database required")
	}
	t.Run("fresh", func(t *testing.T) { runPreviewScenario(t, customerFreshBrowser) })
	t.Run("replay", func(t *testing.T) { runPreviewScenario(t, customerBrowser) })
}

func runCustomerBrowser(t *testing.T, ctx context.Context, h *Handler, gateway *previewgateway.Gateway, token, project, machine, replayHost string, routeHost func() string, withdraw func()) (*http.Cookie, string) {
	t.Helper()
	material, leaf, dashboardKey := customerBrowserCertificates(t)
	defer clear(material.KeyPEM)
	pin := func(der []byte) string {
		t.Helper()
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal("invalid fixture certificate")
		}
		hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return base64.StdEncoding.EncodeToString(hash[:])
	}
	newServer := func(handler http.Handler) *httptest.Server {
		server := httptest.NewUnstartedServer(handler)
		server.Config.ReadHeaderTimeout = 5 * time.Second
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		return server
	}
	dashboard := newServer(h)
	dashboard.Listener = tls.NewListener(dashboard.Listener, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: material.Dashboard, PrivateKey: dashboardKey}}})
	dashboard.Start()
	defer dashboard.Close()

	// Match the browser's request to the exact secure cookie issued by
	// bootstrap before letting the gateway relay the navigation.
	var refusedForm, issued atomic.Pointer[[32]byte]
	var visited atomic.Pointer[http.Cookie]
	var unsafeRequest atomic.Bool
	// Hold the next navigation after the signed-in tab sends its cookie,
	// then withdraw on the test goroutine before gateway authorization.
	landed := make(chan struct{})
	recheck := make(chan struct{})
	resume := make(chan struct{})
	var handlers sync.RWMutex
	var draining bool
	preview := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.RLock()
		defer handlers.RUnlock()
		if draining {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		reject := func() {
			unsafeRequest.Store(true)
			w.WriteHeader(http.StatusForbidden)
		}
		host := routeHost()
		if host == "" || r.TLS == nil || r.TLS.ServerName != host || r.Host != host+":8443" || r.Header.Get("Authorization") != "" {
			reject()
			return
		}
		switch {
		case r.Method == http.MethodPost && r.RequestURI == previewgateway.BootstrapPath:
			origin := r.Header.Get("Origin")
			alternate := replayHost != "" && origin == "https://console.example.com:9443"
			if r.Header.Get("Sec-Fetch-Site") != "cross-site" || len(r.Header.Values("Cookie")) != 0 ||
				len(r.Header.Values("Origin")) != 1 || (!alternate && origin != "https://console.example.com") ||
				r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				reject()
				return
			}
			// Compare the raw form bytes across both requests without logging the
			// ticket. Only the gateway may decide the alternate origin's result.
			var form [32]byte
			if replayHost != "" {
				body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
				if err != nil || len(body) == 0 || len(body) > 1024 {
					reject()
					return
				}
				form = sha256.Sum256(body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				if previous := refusedForm.Load(); !alternate && (previous == nil || *previous != form) {
					reject()
					return
				}
			}
			recorder := httptest.NewRecorder()
			gateway.ServeHTTP(recorder, r)
			resp := recorder.Result()
			defer resp.Body.Close()
			if alternate {
				if resp.StatusCode != http.StatusForbidden || len(resp.Header.Values("Set-Cookie")) != 0 ||
					len(resp.Header.Values("Location")) != 0 || issued.Load() != nil || !refusedForm.CompareAndSwap(nil, &form) {
					reject()
					return
				}
				w.WriteHeader(resp.StatusCode)
				return
			}
			cookies := resp.Cookies()
			if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Set-Cookie")) != 1 || len(cookies) != 1 {
				reject()
				return
			}
			c := cookies[0]
			if c.Name != previewgateway.CookieName || c.Value == "" || c.Value == token || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != "/" {
				reject()
				return
			}
			digest := sha256.Sum256([]byte(c.Value))
			if !issued.CompareAndSwap(nil, &digest) {
				reject()
				return
			}
			for key, values := range resp.Header {
				w.Header()[key] = values
			}
			w.WriteHeader(resp.StatusCode)
			io.Copy(w, resp.Body)
		case r.Method == http.MethodGet && (r.RequestURI == "/" || r.RequestURI == "/after-withdrawal"):
			cookies := r.Cookies()
			digest := issued.Load()
			if digest == nil || len(r.Header.Values("Referer")) != 0 || len(r.Header.Values("Cookie")) != 1 || len(cookies) != 1 || cookies[0].Name != previewgateway.CookieName || sha256.Sum256([]byte(cookies[0].Value)) != *digest {
				reject()
				return
			}
			if r.RequestURI == "/after-withdrawal" {
				if withdraw == nil || r.Header.Get("Sec-Fetch-Dest") != "document" {
					reject()
					return
				}
				select {
				case <-landed:
				case <-r.Context().Done():
					return
				case <-resume:
					reject()
					return
				}
				select {
				case recheck <- struct{}{}:
				case <-r.Context().Done():
					return
				case <-resume:
					reject()
					return
				}
				<-resume
				gateway.ServeHTTP(w, r)
				return
			}
			gateway.ServeHTTP(w, r)
			if visited.CompareAndSwap(nil, cookies[0]) {
				close(landed)
			} else {
				unsafeRequest.Store(true)
			}
		case r.Method == http.MethodGet && r.RequestURI == "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
		default:
			reject()
		}
	}))
	listener, err := gateway.CustomerListener(ctx, preview.Listener, material)
	if err != nil || listener == nil {
		preview.Listener.Close()
		t.Fatal("customer gateway TLS listener failed")
	}
	preview.Listener = listener
	preview.Start()
	defer preview.Close()

	input, err := json.Marshal(map[string]any{
		"dashboardAddr": dashboard.Listener.Addr().String(), "gatewayAddr": preview.Listener.Addr().String(),
		"pins":  []string{pin(material.Dashboard[0]), pin(leaf)},
		"token": token, "project": project, "machine": machine, "host": replayHost,
	})
	if err != nil {
		t.Fatal("browser input encoding failed")
	}
	defer clear(input)
	child, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(child, "node", "testdata/customer_preview.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH", "SHAPEBOX_PLAYWRIGHT_MODULE"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Stdin = bytes.NewReader(input)
	var out []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		out, err = cmd.Output()
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-recheck:
		func() {
			defer close(resume)
			withdraw()
		}()
		<-done
	case <-done:
		close(resume)
		if withdraw != nil {
			t.Error("missing live browser withdrawal check")
		}
	}
	// Chromium can finish reading before the gateway releases the attachment.
	// CustomerListener.Close also disconnects accepted sockets, so wait for
	// active handlers and prevent new gateway work before closing it.
	handlers.Lock()
	draining = true
	handlers.Unlock()
	preview.Close()
	cookie := visited.Load()
	var report struct {
		Passed                     bool
		Stage, Version, RequestKey string
	}
	if json.Unmarshal(out, &report) != nil || err != nil || !report.Passed || cookie == nil || unsafeRequest.Load() || !regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,4}$`).MatchString(report.Version) {
		switch report.Stage {
		case "startup", "dashboard", "project", "machine", "prepare", "alternate port", "submit", "headers", "form", "response", "preview", "cookies", "ticket cleanup", "dismiss", "withdrawal":
		default:
			report.Stage = "unknown"
		}
		t.Fatalf("customer browser failed at %s (bootstrap=%t navigation=%t unsafe=%t)", report.Stage, issued.Load() != nil, cookie != nil, unsafeRequest.Load())
	}
	t.Log("customer bootstrap and preview cookie verified in Chromium", report.Version)
	return cookie, report.RequestKey
}
