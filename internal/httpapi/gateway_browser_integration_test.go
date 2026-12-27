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
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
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
	// Preview policy needs two distinct browser sites. Chromium maps only
	// the dashboard name to this disposable TLS listener on loopback.
	const origin = "https://console.example.com"
	policy, err := previeworigin.New(origin, "https://apps.example.org")
	must(err)
	host, err := policy.RouteHost(f.project, machine, "browser-preview")
	must(err)
	preview, _, err := store.CreatePreview(ctx, operator, f.project, machine, "browser-preview", 8080, host)
	must(err)
	command, _, err := store.AdmitExec(ctx, operator.User.ID, f.project, machine, "browser-exec",
		machines.ExecInput{Argv: []string{"/bin/true"}, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024})
	must(err)
	job, _, err := store.AdmitExecJob(ctx, operator.User.ID, f.project, machine, "browser-job",
		machines.ExecJobInput{Argv: []string{"/bin/true"}, Env: []string{}, Cwd: "/", MaxRuntimeMS: 1000, TailBytes: 16})
	must(err)
	cfg := config.Config{Listen: addr, ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	api, err := NewWithTerminalRelay(f.service, cfg, nil, store, broker, ctx)
	must(err)
	must(EnableDesktopRelay(api, desktoprelay.New(ctx), ctx))
	must(EnableFileStreamRelay(api, filestreamrelay.New(ctx), ctx))
	must(EnablePreviewRelay(api, previewrelay.New(ctx), ctx, &policy))

	type attempt struct{ Path, Protocol string }
	var attempts []attempt
	type denial struct{ method, protocol, body string }
	var controls []string
	const rejected = "{\"error\":\"unauthorized\"}\n"
	expected := make(map[string]denial)
	inventory := "/v1/projects/" + f.project + "/machines"
	base := inventory + "/" + machine + "/"
	known := map[string]string{"machine": machine}
	unknown := map[string]string{"machine": authzHex(t)}
	generation := terminal.MachineGeneration
	checkMachine := func() {
		var present, absent bool
		must(f.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM machines WHERE id=$1 AND project_id=$2 AND generation=$3), NOT EXISTS(SELECT 1 FROM machines WHERE id=$4)",
			machine, f.project, generation, unknown["machine"]).Scan(&present, &absent))
		if !present || !absent || generation < 1 {
			t.Fatal("invalid machine control")
		}
	}
	checkMachine()
	checks := []func(){checkMachine}
	controls = append(controls, inventory+"?id="+machine)
	for _, id := range []string{machine, unknown["machine"]} {
		expected[inventory+"?id="+id] = denial{"GET", "", rejected}
	}
	for _, surface := range []struct{ key, collection, table, id, suffix, protocol, denial string }{
		{"exec", "exec", "machine_execs", command.ID, "", "", ""},
		{"job", "exec-jobs", "machine_exec_jobs", job.ID, "", "", ""},
		{"preview", "previews", "preview_routes", preview.ID, "", "", ""},
		{"terminal", "terminals", "terminal_sessions", terminal.ID, "attach", terminalProtocol, "terminal_denied"},
		{"desktop", "desktops", "desktop_sessions", desktop.ID, "attach", desktoprelay.BrowserProtocol, "desktop_denied"},
		{"file", "file-transfers", "file_transfers", file.ID, "stream", filestreamrelay.BrowserProtocol, "file_transfer_denied"},
	} {
		absent := authzHex(t)
		known[surface.key], unknown[surface.key] = surface.id, absent
		query := "SELECT project_id,machine_id,id FROM " + surface.table
		check := func() {
			var present, missing bool
			must(f.db.QueryRowContext(ctx, "WITH records AS ("+query+" WHERE id IN ($1,$2)) SELECT EXISTS(SELECT 1 FROM records WHERE id=$1 AND project_id=$3 AND machine_id=$4), NOT EXISTS(SELECT 1 FROM records WHERE id=$2)", surface.id, absent, f.project, machine).Scan(&present, &missing))
			if !present || !missing {
				t.Fatal("invalid known or absent gateway control", surface.collection)
			}
		}
		check()
		checks = append(checks, check)
		controls = append(controls, base+surface.collection+"/"+surface.id)
		for _, id := range []string{surface.id, absent} {
			resource := base + surface.collection + "/" + id
			expected[resource] = denial{"GET", "", rejected}
			if surface.key == "preview" {
				expected[resource+"/bootstrap-tickets"] = denial{"POST", "", rejected}
			}
			if surface.protocol == "" {
				continue
			}
			expected[resource+"/tickets"] = denial{"POST", "", rejected}
			path := resource + "/" + surface.suffix
			attempts = append(attempts, attempt{path, surface.protocol})
			expected[path] = denial{"GET", surface.protocol, "{\"error\":\"" + surface.denial + "\"}\n"}
		}
	}
	var mu sync.Mutex
	seen := make(map[string]int)
	// WebSocket errors hide the HTTP denial. Only release the actual,
	// validated response once, to the same foreign browser session.
	pending := make(map[string]map[string]any)
	consumed := make(map[string]bool)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<!doctype html><title>A1 fixture</title>"))
			return
		}
		if r.URL.Path == "/_fixture/denial" {
			query := r.URL.Query()
			cookies := r.CookiesNamed("__Host-shapebox")
			if r.Method != http.MethodGet || len(query) != 1 || len(query["path"]) != 1 ||
				len(cookies) != 1 || cookies[0].Value != login.SessionToken ||
				r.Header.Get("Sec-Fetch-Site") != "same-origin" {
				t.Error("invalid browser denial read")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			path := query.Get("path")
			mu.Lock()
			capture, ok := pending[path]
			if ok && !consumed[path] {
				delete(pending, path)
				consumed[path] = true
			} else {
				ok = false
			}
			mu.Unlock()
			if !ok {
				t.Error("missing or repeated browser denial read")
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, capture)
			return
		}
		uri := r.URL.RequestURI()
		want, ok := expected[uri]
		if !ok {
			api.ServeHTTP(w, r)
			return
		}
		cookies := r.CookiesNamed("__Host-shapebox")
		if r.Method != want.method || len(cookies) != 1 {
			t.Error("unexpected gateway browser request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if want.protocol != "" {
			if r.Header.Get("Origin") != origin || r.Header.Get("Upgrade") != "websocket" ||
				r.Header.Get("Sec-WebSocket-Protocol") != want.protocol {
				t.Error("unexpected upgrade metadata")
				w.WriteHeader(http.StatusBadRequest)
				return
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
					seen[key+uri]++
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
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writer := &gatewayBrowserWriter{ResponseWriter: w, Hijacker: w.(http.Hijacker)}
		api.ServeHTTP(writer, r)
		contentType, body := writer.Header().Get("Content-Type"), writer.body.String()
		if writer.status != 403 || contentType != "application/json" || body != want.body {
			t.Error("missing exact gateway denial")
			return
		}
		mu.Lock()
		seen[uri]++
		if want.protocol != "" && seen[uri] == 1 {
			pending[uri] = map[string]any{"status": writer.status, "content_type": contentType, "body": body}
		}
		mu.Unlock()
	})
	server.StartTLS()
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	input, err := json.Marshal(map[string]any{
		"origin": origin, "pin": base64.StdEncoding.EncodeToString(pin[:]), "token": login.SessionToken,
		"user": user.UserID, "foreign": project.ProjectID, "target": f.project, "attempts": attempts,
		"operatorToken": token, "operator": operator.User.ID, "controls": controls,
		"dashboardAddr": addr,
		"scope": map[string]any{
			"origin": origin, "generation": generation, "receipt_id": authzHex(t),
			"project_id": f.project, "foreign_project_id": project.ProjectID,
			"user_id": operator.User.ID, "foreign_user_id": user.UserID,
			"known": known, "unknown": unknown,
		},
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
	if err != nil || string(out) != "seven controls, twenty-eight refused\n" {
		switch string(out) {
		case "operator failed\n", "foreign failed\n", "fixture failed\n":
			t.Fatalf("Chromium gateway verification: %s", out)
		default:
			t.Fatal("Chromium gateway verification failed")
		}
	}
	for _, check := range checks {
		check()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(expected) != 28 || len(controls) != 7 || len(seen) != 36 ||
		len(pending) != 0 || len(consumed) != 6 || seen["missing csrf "+base+"terminals/"+terminal.ID] != 1 {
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
