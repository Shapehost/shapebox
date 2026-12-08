package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestExecJobStableIdentityWaitAndCancelWithoutPrivatePersistence(t *testing.T) {
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	hash := strings.Repeat("d", 64)
	var bodies [][]byte
	polls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		record := machines.ExecJobRecord{ID: id, ProjectID: project, MachineID: machine, CommandSHA256: hash, State: guestexecjob.StateRunning}
		switch {
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/exec-jobs"):
			bodies = append(bodies, raw)
			if len(bodies) == 1 {
				conn, _, _ := w.(http.Hijacker).Hijack()
				conn.Close()
				return
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"job": record, "replayed": true})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/"+id+"/cancel"):
			if string(raw) != `{}` {
				t.Error("cancel body", string(raw))
			}
			record.CancelRequested = true
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(record)
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/exec-jobs/"+id):
			polls++
			if polls == 1 {
				w.WriteHeader(503)
				w.Write([]byte(`{"error":"temporarily_unavailable"}`))
				return
			}
			if polls >= 3 {
				code := 0
				record.State = guestexecjob.StateExited
				record.Observation = &guestexecjob.Observation{Version: 1, JobID: id, CommandSHA256: hash, State: guestexecjob.StateExited, ExitCode: &code, Stdout: []byte("private-output"), StdoutBytes: 14}
			}
			json.NewEncoder(w).Encode(record)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "job@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	input := ExecJobInput{Argv: []string{"/usr/bin/apt-get", "install", "-y", "private-package"}, Env: []string{"B=2", "A=1"}, Cwd: "/", MaxRuntimeMS: 600000, TailBytes: 4096}
	if _, e := c.ExecJobStart(context.Background(), "install", project, machine, input); e == nil {
		t.Fatal("lost reply accepted")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	reordered := input
	reordered.Env = []string{"A=1", "B=2"}
	if _, e := c.ExecJobStart(context.Background(), "install", project, machine, reordered); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("retry changed the admission identity")
	}
	changed := input
	changed.MaxRuntimeMS++
	if _, e := c.ExecJobStart(context.Background(), "install", project, machine, changed); e == nil || len(bodies) != 2 {
		t.Fatal("request name rebound to different input")
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		data, _ := os.ReadFile(filepath.Join(dir, entry.Name()))
		if strings.Contains(string(data), "private-package") || strings.Contains(string(data), "private-output") {
			t.Fatal("private job input or output persisted locally")
		}
	}
	if _, e := c.ExecJobCancel(context.Background(), project, machine, id); e != nil {
		t.Fatal(e)
	}
	data, e := c.WaitExecJob(context.Background(), project, machine, id, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	var final machines.ExecJobRecord
	if json.Unmarshal(data, &final) != nil || final.State != guestexecjob.StateExited || polls != 3 {
		t.Fatalf("wait: %s polls=%d", data, polls)
	}
	if _, e = c.ExecJobStatus(context.Background(), project, strings.Repeat("e", 32), id); e == nil {
		t.Fatal("cross-machine job record accepted")
	}
}

func TestInvalidExecJobInputIsRefusedLocally(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		t.Error("invalid input reached the server")
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "job@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	for _, in := range []ExecJobInput{
		{Argv: []string{"relative"}, Cwd: "/", MaxRuntimeMS: 1000, TailBytes: 1},
		{Argv: []string{"/bin/true"}, Cwd: "/", MaxRuntimeMS: guestexecjob.MaxRuntimeCeiling.Milliseconds() + 1, TailBytes: 1},
		{Argv: []string{"/bin/true"}, Cwd: "/", MaxRuntimeMS: 1000, TailBytes: guestexecjob.MaxTailBytes + 1},
	} {
		if _, e := c.ExecJobStart(context.Background(), "bad", strings.Repeat("a", 32), strings.Repeat("b", 32), in); e == nil {
			t.Fatal("invalid input accepted", in)
		}
	}
}
