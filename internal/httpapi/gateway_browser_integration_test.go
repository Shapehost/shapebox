//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
)

// Browser WebSocket errors hide the HTTP response. Observe the actual writer
// while preserving the handler's ability to accept an upgrade.
type gatewayBrowserWriter struct {
	http.ResponseWriter
	http.Hijacker
	status int
	body   bytes.Buffer
}

func (w *gatewayBrowserWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *gatewayBrowserWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.body.Write(p[:n])
	return n, err
}

func TestA1GatewayBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_A1_BROWSER") != "1" {
		t.Skip("requires the hosted Chromium fixture")
	}
	db, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil || !oidcBrowserDatabaseAllowed(db) {
		t.Fatal("isolated loopback database required")
	}
	f, machine, broker := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	token, _ := gatewayMember(t, f, f.project, "operator")
	operator, err := f.service.Authenticate(ctx, token)
	must(err)
	store := f.handler.machines
	terminal, _, err := store.CreateTerminal(ctx, operator, f.project, machine, "browser-terminal",
		guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 120000})
	must(err)
	desktop, _, err := store.CreateDesktop(ctx, operator, f.project, machine, "browser-desktop", "view")
	must(err)
	file, _, err := store.CreateFileTransfer(ctx, operator, f.project, machine, "browser-file",
		machines.FileTransferInput{Action: "get", Name: "fixture.bin", MaxBytes: 1024})
	must(err)

	const email, password = "browser-foreign@example.test", "ordinary fixture browser password"
	user, err := f.service.Provision(ctx, f.token, authzHex(t), "user.create", auth.ProvisionSpec{Email: email}, password)
	must(err)
	project, err := f.service.Provision(ctx, f.token, authzHex(t), "project.create", auth.ProvisionSpec{Name: "Foreign", OwnerID: user.UserID}, "")
	must(err)
	login, err := f.service.Login(ctx, email, password)
	must(err)

	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	addr := server.Listener.Addr().String()
	origin := "https://" + addr
	cfg := config.Config{Listen: addr, ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	api, err := NewWithTerminalRelay(f.service, cfg, nil, store, broker, ctx)
	must(err)
	must(EnableDesktopRelay(api, desktoprelay.New(ctx), ctx))
	must(EnableFileStreamRelay(api, filestreamrelay.New(ctx), ctx))

	type attempt struct{ Path, Protocol string }
	var attempts []attempt
	type denial struct{ method, protocol, body string }
	var controls []string
	const rejected = "{\"error\":\"unauthorized\"}\n"
	expected := make(map[string]denial)
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/"
	var checks []func()
	for _, surface := range []struct{ collection, id, suffix, protocol, denial string }{
		{"terminals", terminal.ID, "attach", terminalProtocol, "terminal_denied"},
		{"desktops", desktop.ID, "attach", desktoprelay.BrowserProtocol, "desktop_denied"},
		{"file-transfers", file.ID, "stream", filestreamrelay.BrowserProtocol, "file_transfer_denied"},
	} {
		absent := authzHex(t)
		query := map[string]string{
			"terminals":      "SELECT project_id,machine_id,id FROM terminal_sessions",
			"desktops":       "SELECT project_id,machine_id,id FROM desktop_sessions",
			"file-transfers": "SELECT project_id,machine_id,id FROM file_transfers",
		}[surface.collection]
		check := func() {
			var known, missing bool
			must(f.db.QueryRowContext(ctx, "WITH records AS ("+query+" WHERE id IN ($1,$2)) SELECT EXISTS(SELECT 1 FROM records WHERE id=$1 AND project_id=$3 AND machine_id=$4), NOT EXISTS(SELECT 1 FROM records WHERE id=$2)", surface.id, absent, f.project, machine).Scan(&known, &missing))
			if !known || !missing {
				t.Fatal("invalid known or absent gateway control", surface.collection)
			}
		}
		check()
		checks = append(checks, check)
		controls = append(controls, base+surface.collection+"/"+surface.id)
		for _, id := range []string{surface.id, absent} {
			resource := base + surface.collection + "/" + id
			expected[resource] = denial{"GET", "", rejected}
			expected[resource+"/tickets"] = denial{"POST", "", rejected}
			path := resource + "/" + surface.suffix
			attempts = append(attempts, attempt{path, surface.protocol})
			expected[path] = denial{"GET", surface.protocol, "{\"error\":\"" + surface.denial + "\"}\n"}
		}
	}
	var mu sync.Mutex
	seen := make(map[string]int)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<!doctype html><title>A1 fixture</title>"))
			return
		}
		want, ok := expected[r.URL.Path]
		if !ok {
			api.ServeHTTP(w, r)
			return
		}
		cookies := r.CookiesNamed("__Host-shapebox")
		if r.Method != want.method || r.URL.RawQuery != "" || len(cookies) != 1 {
			t.Error("unexpected gateway browser request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if want.protocol != "" {
			if r.Header.Get("Origin") != origin || r.Header.Get("Upgrade") != "websocket" ||
				r.Header.Get("Sec-WebSocket-Protocol") != want.protocol {
				t.Error("unexpected upgrade metadata")
			}
		} else {
			if r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.Header.Get("Sec-Fetch-Mode") != "cors" ||
				r.Header.Get("Sec-Fetch-Dest") != "empty" {
				t.Error("unexpected native fetch metadata")
			}
			if r.Method == "GET" {
				if len(r.Header.Values("Origin")) != 0 {
					t.Error("native same-origin read unexpectedly included Origin")
				}
				key := "operator "
				if _, terminalRead := terminalPath(r.URL.Path); terminalRead {
					if cookies[0].Value == token && len(r.Header.Values("X-CSRF-Token")) == 0 {
						key = "missing csrf "
					} else if r.Header.Get("X-CSRF-Token") != auth.CSRF(cookies[0].Value) {
						t.Error("unexpected terminal read binding")
					}
				}
				if cookies[0].Value == token {
					mu.Lock()
					seen[key+r.URL.Path]++
					mu.Unlock()
					api.ServeHTTP(w, r)
					return
				}
			} else if r.Header.Get("Origin") != origin || r.Header.Get("X-CSRF-Token") != auth.CSRF(login.SessionToken) {
				t.Error("unexpected ticket request binding")
			}
		}
		if cookies[0].Value != login.SessionToken {
			t.Error("foreign session changed")
		}
		writer := &gatewayBrowserWriter{ResponseWriter: w, Hijacker: w.(http.Hijacker)}
		api.ServeHTTP(writer, r)
		if writer.status != 403 || writer.Header().Get("Content-Type") != "application/json" || writer.body.String() != want.body {
			t.Error("missing exact gateway denial")
		}
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
	})
	server.StartTLS()
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	input, err := json.Marshal(map[string]any{
		"origin": origin, "pin": base64.StdEncoding.EncodeToString(pin[:]), "token": login.SessionToken,
		"user": user.UserID, "foreign": project.ProjectID, "target": f.project, "attempts": attempts,
		"operatorToken": token, "operator": operator.User.ID, "controls": controls,
	})
	must(err)
	cmd := exec.CommandContext(ctx, "node", "../../scripts/ci/a1-gateway-browser.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH", "SHAPEBOX_PLAYWRIGHT_MODULE"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil || string(out) != "three controls, eighteen refused\n" {
		t.Fatal("Chromium gateway verification failed")
	}
	for _, check := range checks {
		check()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(expected) != 18 || len(seen) != 22 || seen["missing csrf "+base+"terminals/"+terminal.ID] != 1 {
		t.Fatal("incomplete browser gateway coverage")
	}
	for path := range expected {
		if seen[path] != 1 {
			t.Fatal("missing or repeated foreign request")
		}
	}
	for _, path := range controls {
		if seen["operator "+path] != 1 {
			t.Fatal("missing or repeated operator control")
		}
	}
}
