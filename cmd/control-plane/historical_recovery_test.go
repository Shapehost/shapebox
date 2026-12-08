package main

import (
	"context"
	"flag"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func recoveryAllowedRoutes() []struct{ method, path string } {
	id := strings.Repeat("a", 32)
	project := "/v1/projects/project_1"
	routes := []struct{ method, path string }{}
	for _, p := range []string{"/healthz", "/readyz", "/v1/session", "/v1/projects", "/v1/nodes", project + "/machines", project + "/checkpoints/" + id, project + "/operations/" + id, project + "/machines/" + id + "/checkpoint-resume-disposals/" + id} {
		routes = append(routes, struct{ method, path string }{"GET", p})
	}
	for _, p := range []string{"/v1/login", "/v1/logout", "/v1/node-certificate-recoveries/redeem", "/v1/nodes/" + id + "/certificate-recovery", "/v1/nodes/" + id + "/certificate-recoveries/" + id + "/cancel", project + "/machines/" + id + "/checkpoint-resume-retire", project + "/machines/" + id + "/checkpoint-resume-dispose", "/v1/nodes/checkpoints/next", "/v1/nodes/checkpoints/resume-retirement-prepare-authorize", "/v1/nodes/checkpoints/resume-retirement-authorize", "/v1/nodes/checkpoints/resume-retirement-complete", "/v1/nodes/checkpoints/resume-disposal-next", "/v1/nodes/checkpoints/resume-disposal-prepare-authorize", "/v1/nodes/checkpoints/resume-disposal-authorize", "/v1/nodes/checkpoints/resume-disposal-complete"} {
		routes = append(routes, struct{ method, path string }{"POST", p})
	}
	for _, p := range []string{
		"/v1/nodes/commands/desired",
		"/v1/nodes/commands/observe",
		"/v1/nodes/commands/stopped",
		"/v1/nodes/commands/authorize-delete",
		"/v1/nodes/commands/deleted",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-next",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-complete",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-next",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-complete",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-repair-next",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-next",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-complete",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize",
		"/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize",
	} {
		routes = append(routes, struct{ method, path string }{"POST", p})
	}
	for _, action := range []string{"checkpoint-ordinary-resume-recover", "checkpoint-ordinary-resume-recovery-repair", "checkpoint-ordinary-resume-dispose", "checkpoint-ordinary-resume-disposal-repair", "checkpoint-ordinary-resume-cleanup", "checkpoint-ordinary-resume-cleanup-repair", "stop", "delete"} {
		routes = append(routes, struct{ method, path string }{"POST", project + "/machines/" + id + "/" + action})
	}
	return routes
}
func TestHistoricalRecoveryExactRouteBoundary(t *testing.T) {
	for _, route := range recoveryAllowedRoutes() {
		t.Run(route.method+route.path, func(t *testing.T) {
			request := httptest.NewRequest(route.method, route.path, nil)
			request.Header.Set("Origin", "https://original.example")
			request.Header.Set("Cookie", "session=protected")
			request.Header.Set("X-CSRF-Token", "protected")
			calls := 0
			h := historicalRecoveryHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r != request || r.Header.Get("Cookie") != "session=protected" || r.Header.Get("Origin") != "https://original.example" || r.Header.Get("X-CSRF-Token") != "protected" {
					t.Fatal("auth context altered")
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			out := httptest.NewRecorder()
			h.ServeHTTP(out, request)
			if calls != 1 || out.Code != 401 {
				t.Fatal("existing authorization bypassed", calls, out.Code)
			}
			for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
				if method == route.method {
					continue
				}
				r := httptest.NewRequest(method, route.path, nil)
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				if out.Code != 403 || calls != 1 {
					t.Fatal("method alias reached handler", method)
				}
			}
			for _, path := range []string{route.path + "/", route.path + "?", route.path + "?x=y", route.path + "/extra", "/" + route.path, strings.Replace(route.path, "/", "/%2e/", 1), strings.Replace(route.path, "/", "/%2f", 1), strings.Replace(route.path, "v1", "%761", 1), strings.ToUpper(route.path)} {
				if path == route.path {
					continue
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, httptest.NewRequest(route.method, path, nil))
				if out.Code != 403 || calls != 1 {
					t.Fatal("noncanonical alias reached handler", path)
				}
			}
		})
	}
}
func TestHistoricalRecoveryDeniesOrdinaryAndUnknownRoutes(t *testing.T) {
	id := strings.Repeat("a", 32)
	paths := []string{"/", "/login", "/setup", "/static/app.js", "/v1/bootstrap", "/v1/account/password", "/v1/node-enrollments", "/v1/node-enrollments/redeem", "/v1/nodes/heartbeat", "/v1/nodes/rotate", "/v1/nodes/rotate/ack", "/v1/nodes/qualification/challenge", "/v1/nodes/commands/next", "/v1/nodes/checkpoints/resume-authorize", "/v1/nodes/checkpoints/cleanup-authorize", "/v1/nodes/checkpoints/cold-next", "/v1/nodes/commands/authorize-stop", "/v1/nodes/commands/authorize-start", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-complete", "/v1/projects/p/machines/" + id + "/start", "/v1/unknown", "/v1/projects/p/machines/" + id + "/resume", "/v1/projects/p/machines/" + id + "/checkpoint-delete", "/v1/projects/p/checkpoints/" + id + "/collect", "/v1/projects/p/operations/" + id + "/events", "/v1/nodes/nothex/certificate-recovery", "/v1/nodes/nothex/certificate-recoveries/" + id + "/cancel", "/v1/nodes/" + id + "/certificate-recoveries/nothex/cancel", "/v1/nodes/" + id + "/certificate-recoveries/" + id, "/v1/nodes/" + id + "/certificate-recoveries/" + id + "/cancel/x", "/v1/node-enrollments/" + id + "/cancel", "/v1/projects/p/machines/nothex/checkpoint-resume-retire"}
	h := historicalRecoveryHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Fatal("forbidden route delegated", r.Method, r.URL.Path)
	}))
	for _, path := range paths {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			out := httptest.NewRecorder()
			h.ServeHTTP(out, httptest.NewRequest(method, path, nil))
			if out.Code != 403 {
				t.Fatal(method, path, out.Code)
			}
		}
	}
}
func TestHistoricalRecoveryDisablesScheduledMaintenance(t *testing.T) {
	var calls atomic.Int32
	stop := startControlPlaneMaintenance(context.Background(), true, func(context.Context) { calls.Add(1) })
	stop()
	if calls.Load() != 0 {
		t.Fatal("recovery started scheduled work")
	}
	started := make(chan struct{})
	stop = startControlPlaneMaintenance(context.Background(), false, func(ctx context.Context) { calls.Add(1); close(started); <-ctx.Done() })
	<-started
	stop()
	if calls.Load() != 1 {
		t.Fatal("normal maintenance changed")
	}
}
func TestHistoricalRecoveryRejectsRelaysBeforeConfigOrMigration(t *testing.T) {
	for mask := 1; mask < 16; mask++ {
		if validateHistoricalRecoveryFlags(true, mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0) == nil {
			t.Fatal("recovery relay accepted")
		}
		if validateHistoricalRecoveryFlags(false, mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0) != nil {
			t.Fatal("normal flags changed")
		}
	}
	oldArgs, oldFlags := os.Args, flag.CommandLine
	defer func() { os.Args = oldArgs; flag.CommandLine = oldFlags }()
	os.Args = []string{"control-plane", "--config", "/does-not-exist", "--historical-recovery", "--file-stream-relay"}
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	if e := run(); e == nil || e.Error() != "historical recovery cannot enable relays or preview" {
		t.Fatal("mode validation was not before config/database startup", e)
	}
}

// Exercise the real API beneath the outer mode filter: the filter must not
// convert route permission into browser or node authority.
func TestHistoricalRecoveryComposesRealAuthentication(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://127.0.0.1:8443", DatabaseURLFile: "/protected/database.url", TLSCertFile: "/protected/tls.pem", TLSKeyFile: "/protected/tls-key.pem"}
	// Every subtest comes from one test address; this test is about the mode
	// filter, not request rates, so the address and anonymous ceilings are raised.
	high := &config.RateConfig{Burst: 1_000_000, PerSecond: 1_000_000}
	cfg.Limits = &config.RequestLimitsConfig{Client: high, AnonymousGlobal: high}
	api, err := httpapi.NewWithMachines(auth.NewService(nil), cfg, enrollment.NewStore(nil, nil), machines.NewStore(nil))
	if err != nil {
		t.Fatal(err)
	}
	h := historicalRecoveryHandler(api)
	for _, route := range recoveryAllowedRoutes() {
		if route.method != "POST" || !(strings.Contains(route.path, "ordinary-resume-") || strings.HasPrefix(route.path, "/v1/nodes/commands/") || strings.HasSuffix(route.path, "/stop") || strings.HasSuffix(route.path, "/delete")) {
			continue
		}
		for _, mode := range []string{"anonymous", "foreign-origin", "browser-cookie-on-node"} {
			if mode == "browser-cookie-on-node" && !strings.HasPrefix(route.path, "/v1/nodes/") {
				continue
			}
			t.Run(route.path+"/"+mode, func(t *testing.T) {
				r := httptest.NewRequest("POST", cfg.ExternalOrigin+route.path, strings.NewReader("{}"))
				r.Header.Set("Content-Type", "application/json")
				want := 401
				if strings.HasPrefix(route.path, "/v1/projects/") {
					r.Header.Set("Origin", cfg.ExternalOrigin)
				}
				if mode == "foreign-origin" {
					r.Header.Set("Origin", "https://foreign.example")
					want = 403
				}
				if mode == "browser-cookie-on-node" {
					r.Header.Set("Cookie", "__Host-agents-cloud=irrelevant")
					want = 403
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("status %d want %d: %s", w.Code, want, w.Body.String())
				}
			})
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", cfg.ExternalOrigin+"/v1/projects/p/machines", strings.NewReader("{}")))
	if w.Code != 403 {
		t.Fatal("creation delegated", w.Code)
	}
}
