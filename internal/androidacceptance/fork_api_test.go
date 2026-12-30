package androidacceptance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Exercise the browser-facing client and the actual operation JSON shape.
// A restore admission doesn't itself name the snapshot it used.
func TestClientForkOperationBinding(t *testing.T) {
	m := machines.Machine{ID: "fork", ProjectID: "project", TemplateID: "tmpl",
		NodeID: "node", NodeGenerationSHA256: hexN(1, 64), AssignmentID: "assignment", AssignmentEpoch: 1,
		Generation: 1, OperationID: "op", CurrentOperationID: "op", DesiredState: "running", ObservedState: "pending"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "fixture", Path: "/", HttpOnly: true})
			enc.Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "fixture", "expires_at": time.Now().Add(time.Hour)})
		case "POST /v1/projects/project/machines":
			w.WriteHeader(http.StatusAccepted)
			enc.Encode(map[string]any{"machine": m, "replayed": true})
		case "POST /v1/projects/project/machines/source/stop":
			w.WriteHeader(http.StatusAccepted)
			enc.Encode(map[string]any{"stop": machines.StopRequest{MachineID: "source", NodeID: "node", CreateOperationID: "start", OperationID: "stop", CommandSHA256: hexN(8, 64)}, "replayed": false})
		case "POST /v1/projects/project/machines/source/start":
			start := m
			start.ID, start.OperationID, start.CurrentOperationID = "source", "owner", "start"
			start.AssignmentID, start.Generation = "next", 2
			w.WriteHeader(http.StatusAccepted)
			enc.Encode(map[string]any{"machine": start, "replayed": false})
		case "POST /v1/projects/project/snapshots/snap/restore":
			w.WriteHeader(http.StatusAccepted)
			enc.Encode(map[string]any{"machine": m, "replayed": false})
		case "GET /v1/projects/project/operations/op":
			enc.Encode(operations.Operation{ID: "op", ProjectID: "project", Action: "machine.restore", Status: "pending", DesiredState: json.RawMessage(`{"target":"snap"}`)})
		case "GET /v1/projects/project/machines":
			enc.Encode(map[string]any{"machines": []machines.Machine{m}})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	client, err := userclient.Open(userclient.Config{Origin: srv.URL, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Login(t.Context(), "user@example.test", "test"); err != nil {
		t.Fatal(err)
	}
	a := ClientAPI{C: client, Project: "project"}
	if _, err := a.CreateMachine(t.Context(), "dev-create", "tmpl"); err != nil {
		t.Fatalf("development replay: %v", err)
	}
	a.RequireFreshLaunch = true
	if got, err := a.CreateMachine(t.Context(), "bound-create", "tmpl"); err == nil || got.ID != "" {
		t.Fatal("release accepted replayed source")
	}
	start, err := a.StartMachine(t.Context(), "start-request", "source")
	if err != nil || start.OperationID != "owner" || start.CurrentOperationID != "start" || start.AssignmentID != "next" || start.Generation != 2 || start.ObservedState != "pending" {
		t.Fatalf("start admission %+v: %v", start, err)
	}
	stop, err := a.StopMachine(t.Context(), "stop-request", "source")
	if err != nil || stop.MachineID != "source" || stop.NodeID != "node" || stop.CreateOperationID != start.CurrentOperationID || stop.OperationID != "stop" || stop.CommandSHA256 != hexN(8, 64) {
		t.Fatalf("stop admission %+v: %v", stop, err)
	}
	f, err := a.RestoreSnapshot(t.Context(), "fork-request", "snap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartMachine(t.Context(), "start-request", "source"); err == nil {
		t.Fatal("release accepted cached start")
	}
	if _, err := a.RestoreSnapshot(t.Context(), "fork-request", "snap"); err == nil {
		t.Fatal("release accepted cached restore")
	}
	d := Driver{API: a, source: machines.Machine{ID: "source", OperationID: "source-op", AssignmentID: "first"}}
	s := machines.Snapshot{ID: "snap", ProjectID: m.ProjectID, TemplateID: m.TemplateID, NodeID: m.NodeID}
	if err := d.verifyFork(t.Context(), f, s); err != nil {
		t.Fatal(err)
	}
	s.ID = "other"
	if err := d.verifyFork(t.Context(), f, s); err == nil {
		t.Fatal("restore of another snapshot accepted")
	}
}
