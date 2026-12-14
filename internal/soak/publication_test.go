package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSeed() PublicationSeed {
	return PublicationSeed{strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64)}
}

func TestPublicationSeedOptIn(t *testing.T) {
	cfg := testConfig(t, Target{Name: "cp", URL: "http://localhost:9000"})
	cfg.PollInterval.Duration, cfg.SampleInterval.Duration = time.Second, time.Second
	seed := testSeed()
	cfg.PublicationSeed = &seed
	for _, weight := range []int{0, -1, 1} {
		cfg.Mix.PublicationRestore = weight
		if (cfg.Validate() == nil) != (weight > 0) {
			t.Fatal(weight)
		}
	}
	cfg.PublicationSeed = nil
	if cfg.Validate() == nil {
		t.Fatal("missing seed")
	}
	original := fmt.Sprintf(`{"project_id":"p1","id":"%s","state":"released","source_manifest_sha256":"%s"}`, seed.ID, seed.SourceManifestSHA256)
	for _, change := range [][2]string{{"released", "released"}, {"released", "verified"}, {"released", "pending"}, {"p1", "p2"}, {seed.ID, strings.Repeat("d", 32)}, {seed.SourceManifestSHA256, seed.MarkerSHA256}} {
		if seed.matches("p1", json.RawMessage(strings.Replace(original, change[0], change[1], 1))) != (change[1] == "released" || change[1] == "verified") {
			t.Fatal(change)
		}
	}
	for i, v := range []PublicationSeed{
		{"x", seed.SourceManifestSHA256, seed.MarkerSHA256},
		{seed.ID, "x", seed.MarkerSHA256},
		{seed.ID, seed.SourceManifestSHA256, "x"},
	} {
		cfg.PublicationSeed = &v
		if cfg.Validate() == nil {
			t.Fatal("invalid seed accepted", i)
		}
	}
}

func TestPublicationProbe(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("guest sha256sum missing")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "seed")
	probe := strings.Replace(publicationProbe, "/data/.shapebox-soak-seed", "seed", 1)
	run := func() bool {
		cmd := exec.Command("/bin/sh", "-c", probe, "soak", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
		cmd.Dir = dir
		return cmd.Run() == nil
	}
	if run() {
		t.Fatal("missing marker")
	}
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil || !run() {
		t.Fatal("valid marker refused", err)
	}
	if err := os.WriteFile(path, []byte("xyz"), 0600); err != nil || run() {
		t.Fatal("changed marker", err)
	}
}

func (f *fakeCluster) RestorePublication(ctx context.Context, seed PublicationSeed) (string, string, error) {
	if seed != testSeed() || f.failRestore {
		return "", "", errPublicationSeed
	}
	return f.Create(ctx)
}

type publicationFake struct {
	*fakeCluster
	probeFailure bool
	failMachines bool
	probes       int
}

func (f *publicationFake) Machines(ctx context.Context) (map[string]MachineState, error) {
	if f.failMachines {
		return nil, errors.New("listing unavailable")
	}
	return f.fakeCluster.Machines(ctx)
}

func (f *publicationFake) Exec(ctx context.Context, machine string, argv []string, timeout time.Duration) (int, error) {
	if len(argv) == 5 && argv[2] == publicationProbe && argv[4] == testSeed().MarkerSHA256 {
		f.probes++
		if f.probeFailure {
			return 1, nil
		}
		return 0, nil
	}
	return -1, errors.New("unexpected command")
}

func TestPublicationRestoreFleet(t *testing.T) {
	for _, name := range []string{"success", "rejected", "marker", "preserved", "timeout"} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t, Target{Name: "cp", URL: "http://localhost:9000"})
			seed := testSeed()
			cfg.PublicationSeed = &seed
			cfg.Mix = Mix{Create: 1, PublicationRestore: 1}
			cfg.MaxMachines = 1
			cfg.PreserveOnFailure = name == "preserved"
			rec, err := OpenRecorder(cfg.OutputDirectory)
			if err != nil {
				t.Fatal(err)
			}
			f := &publicationFake{fakeCluster: newFakeCluster(), probeFailure: name == "marker" || name == "preserved"}
			f.failRestore = name == "rejected"
			r := &Runner{Cfg: cfg, Rec: rec, API: f, Rand: func(n int) int { return n - 1 }}
			r.phase.Store(PhaseSteady)
			r.fleet.machines = map[string]*fleetMachine{}
			if name == "timeout" {
				f.failMachines = true
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			if r.pick() != "publication_restore" || !r.runAction(ctx, 1, r.pick()) || r.fleet.pending != 0 {
				t.Fatal("admission or reservation")
			}
			f.failMachines = false
			if name != "rejected" && r.runAction(t.Context(), 1, r.pick()) {
				t.Fatal("exceeded capacity")
			}
			if name == "marker" && r.fleet.claim(r.Rand, "running") != nil {
				t.Fatal("unverified fork escaped")
			}
			r.phase.Store(PhaseDrain)
			if left := r.drain(t.Context()); left != 0 {
				t.Fatal(left)
			}
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			events, err := ReadEvents(cfg.OutputDirectory)
			if err != nil || len(events) == 0 {
				t.Fatal("missing records", err)
			}
			if (events[0].Outcome == "success") != (name == "success") {
				t.Fatal(events)
			}
			if (f.probes == 1) != (name != "rejected" && name != "timeout") {
				t.Fatal(f.probes)
			}
			if (len(f.machines) == 1) != cfg.PreserveOnFailure {
				t.Fatal("unexpected remaining machines", f.machines)
			}
			if cfg.PreserveOnFailure && (r.preserved == nil || len(r.preserved.Kept) != 1 || r.preserved.Kept[0].State != "running") {
				t.Fatal("missing preserved machine")
			}
		})
	}
}

func TestPublicationRestoreRequiresOwnEvidence(t *testing.T) {
	a, b := overlapping()
	a.publication, b.publication = true, true
	ev := Event{Time: at(6), Phase: PhaseSteady, Action: "publication_restore", Outcome: "success", Machine: "m00001", Operation: strings.Repeat("a", 32)}
	b.events = []Event{ev}
	for _, bad := range []string{"absent", "late", "failed", "label", "operation", "valid"} {
		a.events = []Event{ev}
		switch bad {
		case "absent":
			a.events = nil
		case "label":
			a.events[0].Machine = "m00000"
		case "operation":
			a.events[0].Operation = "missing"
		case "late":
			a.events[0].Time = at(11)
		case "failed":
			a.events = append(a.events, ev)
			a.events[1].Error = "publication_marker"
		}
		dir := writeRun(t, a)
		single, err := BuildReport(dir)
		if err != nil || check(single, "run_publication_restores") == nil || (check(single, "run_publication_restores").Status == "pass") != (bad == "valid") {
			t.Fatal(bad, err, single.Checks)
		}
		rep, err := Combine([]string{dir, writeRun(t, b)})
		if err != nil || rep.Pass != (bad == "valid") || check(rep, "run_publication_restores") == nil {
			t.Fatal(bad, err, rep.Checks)
		}
	}
}

func TestPublicationUserAPI(t *testing.T) {
	seed := testSeed()
	path := "/v1/projects/p1/publications/" + seed.ID
	var reads, posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "test-cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "u1"}, "csrf": "csrf-secret-value", "expires_at": time.Now().Add(time.Hour)})
		case "GET " + path:
			digest := seed.SourceManifestSHA256
			if reads.Add(1) == 1 {
				digest = strings.Repeat("d", 64)
			}
			json.NewEncoder(w).Encode(map[string]string{"id": seed.ID, "project_id": "p1", "state": "released", "source_manifest_sha256": digest})
		case "POST " + path + "/restore":
			posts.Add(1)
			w.WriteHeader(202)
			fmt.Fprint(w, `{"machine":{"id":"m1","project_id":"p1","operation_id":"op1","current_operation_id":"op1"}}`)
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
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDirectory = state
	api, err := NewUserAPI(t.Context(), cfg, "r1")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	if _, _, err := api.RestorePublication(t.Context(), seed); !errors.Is(err, errPublicationSeed) || posts.Load() != 0 {
		t.Fatal("mismatched pin", err)
	}
	if id, op, err := api.RestorePublication(t.Context(), seed); err != nil || id != "m1" || op != "op1" || posts.Load() != 1 || reads.Load() != 2 {
		t.Fatal("restore", id, op, err)
	}
}
