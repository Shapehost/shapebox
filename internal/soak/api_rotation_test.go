package soak

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the real userclient, including its on-disk request history.
// The fixture counts admissions without running a machine or guest command.
type rotationFixture struct {
	logins, admissions atomic.Int32
	failSecond         bool
}

func (f *rotationFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method + " " + r.URL.Path {
	case "POST /v1/login":
		if f.logins.Add(1) == 2 && f.failSecond {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"error":"unavailable"}`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "fixture", Path: "/", HttpOnly: true})
		json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "u1"}, "csrf": "fixture", "expires_at": time.Now().Add(time.Hour)})
	case "GET /v1/projects/p1/machines":
		fmt.Fprint(w, `{"machines":[{"id":"m1","project_id":"p1","observed_state":"running"}]}`)
	case "POST /v1/projects/p1/machines":
		n := f.admissions.Add(1)
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"machine":{"id":"m%d","project_id":"p1","template_id":"t1","operation_id":"op%d","current_operation_id":"op%d"}}`, n, n, n)
	default:
		http.NotFound(w, r)
	}
}

func (f *rotationFixture) open(t *testing.T) *UserAPI {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	cfg := testConfig(t, Target{Name: "cp", URL: srv.URL})
	cfg.Origin, cfg.DevLoopback = srv.URL, true
	var err error
	cfg.StateDirectory, err = filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewUserAPI(t.Context(), cfg, "rotation")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	return api
}

func TestUserAPIReadAfterFailedRotation(t *testing.T) {
	f := &rotationFixture{failSecond: true}
	api := f.open(t)
	api.requests = requestsPerState
	r, _ := drainRunner(t, api, false, nil, nil)
	r.phase.Store(PhaseSteady)
	if !r.runAction(t.Context(), 1, "create") || r.drain(t.Context()) != 0 || f.admissions.Load() != 0 {
		t.Fatal("failed login before dispatch must not charge an unresolved admission")
	}

	states, err := api.Machines(t.Context())
	if err != nil || states["m1"].Observed != "running" || f.logins.Load() != 2 || api.requests != requestsPerState {
		t.Fatalf("inventory after failed rotation: %v logins=%d requests=%d", err, f.logins.Load(), api.requests)
	}
	if id, op, err := api.Create(t.Context()); err != nil || id != "m1" || op != "op1" || f.admissions.Load() != 1 || f.logins.Load() != 3 {
		t.Fatalf("recovery: id=%q op=%q err=%v admissions=%d logins=%d", id, op, err, f.admissions.Load(), f.logins.Load())
	}
}

func TestUserAPIRequestHistoryAcrossRotations(t *testing.T) {
	f := &rotationFixture{}
	api := f.open(t)
	// Cross the production client's 1024-request per-directory limit in one run.
	const total = 1025
	for i := 1; i <= total; i++ {
		id, op, err := api.Create(t.Context())
		if err != nil || id != fmt.Sprintf("m%d", i) || op != fmt.Sprintf("op%d", i) {
			t.Fatalf("create %d: id=%q op=%q err=%v", i, id, op, err)
		}
	}
	dirs, err := os.ReadDir(api.cfg.StateDirectory)
	wantDirs := (total + requestsPerState - 1) / requestsPerState
	if err != nil || len(dirs) != wantDirs || int(f.logins.Load()) != wantDirs || f.admissions.Load() != total {
		t.Fatalf("directories=%d logins=%d admissions=%d err=%v", len(dirs), f.logins.Load(), f.admissions.Load(), err)
	}
	for i, dir := range dirs {
		entries, err := os.ReadDir(filepath.Join(api.cfg.StateDirectory, dir.Name()))
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "request-") {
				names[e.Name()] = true
			}
		}
		first := i*requestsPerState + 1
		last := min(total, (i+1)*requestsPerState)
		if len(names) != last-first+1 {
			t.Fatalf("rotation %d retained %d requests", i+1, len(names))
		}
		for n := first; n <= last; n++ {
			if !names[fmt.Sprintf("request-soak-rotation-%d.json", n)] {
				t.Fatalf("rotation %d missing request %d", i+1, n)
			}
		}
	}
}
