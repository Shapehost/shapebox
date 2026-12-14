package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPublicationRestoreReplaysOnlyNamedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int
		posts         int
		unresolved    bool
	}{
		{"lost reply", 202, 202, 2, false},
		{"server failure", 503, 202, 2, false},
		{"refused", 409, 0, 1, false},
		{"lost request file", 503, 0, 1, true},
		{"still unavailable", 503, 503, 2, true},
		{"session lost during replay", 503, 401, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := testSeed()
			path := "/v1/projects/p1/publications/" + seed.ID
			state, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var keys []string
			logins := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					logins++
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "test-cookie", Path: "/", HttpOnly: true})
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "u1"}, "csrf": "csrf-secret-value", "expires_at": time.Now().Add(time.Hour)})
				case "GET " + path:
					json.NewEncoder(w).Encode(map[string]string{"id": seed.ID, "project_id": "p1", "state": "released", "source_manifest_sha256": seed.SourceManifestSHA256})
				case "POST " + path + "/restore":
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || len(body["key"]) != 64 {
						t.Error("unexpected request body")
					}
					keys = append(keys, body["key"])
					code := tc.first
					if len(keys) > 1 {
						code = tc.second
					}
					if code == 0 || len(keys) > 2 {
						t.Error("unexpected replay")
						code = 400
					}
					if tc.name == "lost request file" && len(keys) == 1 {
						if err := os.Remove(filepath.Join(state, "r1-0001", "request-soak-r1-1.json")); err != nil {
							t.Error(err)
						}
					}
					w.WriteHeader(code)
					if code != 202 {
						fmt.Fprint(w, `{"error":"conflict"}`)
						return
					}
					if len(keys) == 1 {
						fmt.Fprint(w, `{"machine":`)
						return
					}
					fmt.Fprint(w, `{"machine":{"id":"m1","project_id":"p1","operation_id":"op1","current_operation_id":"op1"},"replayed":true}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			cfg := testConfig(t, Target{Name: "cp", URL: srv.URL})
			cfg.Origin, cfg.DevLoopback = srv.URL, true
			cfg.PublicationSeed = &seed
			cfg.Mix.PublicationRestore = 1
			cfg.StateDirectory = state
			api, err := NewUserAPI(t.Context(), cfg, "r1")
			if err != nil {
				t.Fatal(err)
			}
			defer api.Close()
			id, op, err := api.RestorePublication(t.Context(), seed)
			mu.Lock()
			defer mu.Unlock()
			if len(keys) != tc.posts || logins != 1 || (len(keys) == 2 && keys[0] != keys[1]) {
				t.Fatalf("posts=%d logins=%d or key changed", len(keys), logins)
			}
			if errors.Is(err, errPublicationUnconfirmed) != tc.unresolved {
				t.Fatal("unexpected admission certainty", err)
			}
			if tc.second == 202 {
				if err != nil || id != "m1" || op != "op1" {
					t.Fatal("restore did not recover", err)
				}
			} else if err == nil || id != "" || op != "" {
				t.Fatal("failed admission returned a machine")
			}
		})
	}
}

type unresolvedPublication struct{ *fakeCluster }

func (f unresolvedPublication) RestorePublication(context.Context, PublicationSeed) (string, string, error) {
	return "", "", errPublicationUnconfirmed
}

func TestPublicationUnconfirmedStopsAndDrainsOnlyKnownForks(t *testing.T) {
	cfg := testConfig(t, Target{Name: "cp", URL: "http://localhost:9000"})
	seed := testSeed()
	cfg.PublicationSeed = &seed
	cfg.Mix = Mix{Create: 1, PublicationRestore: 1}
	cfg.MaxMachines = 2
	rec, err := OpenRecorder(cfg.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	f := unresolvedPublication{newFakeCluster()}
	steady, stop := context.WithCancel(t.Context())
	defer stop()
	r := &Runner{Cfg: cfg, Rec: rec, API: f, stopSteady: stop}
	r.phase.Store(PhaseSteady)
	r.fleet.machines = map[string]*fleetMachine{}
	if !r.runAction(t.Context(), 1, "create") || !r.runAction(t.Context(), 1, "publication_restore") {
		t.Fatal("actions skipped")
	}
	if steady.Err() == nil || r.fleet.pending != 0 || r.fleet.unconfirmed != 1 || r.fleet.reserveCreate(cfg.MaxMachines) {
		t.Fatal("unconfirmed admission freed capacity or allowed scheduling")
	}
	r.phase.Store(PhaseDrain)
	if left := r.drain(t.Context()); left != 1 || len(f.machines) != 0 || len(f.actLog) != 1 || !strings.HasPrefix(f.actLog[0], "delete:") {
		t.Fatal("incorrect drain", left, f.actLog)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := ReadEvents(cfg.OutputDirectory)
	if err != nil || len(events) != 3 || events[1].Error != "publication_unconfirmed" || events[1].Machine != "" {
		t.Fatal("unconfirmed event missing", err, events)
	}
}
