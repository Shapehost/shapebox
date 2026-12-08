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

	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestExecLostReplyStableIdentityWithoutPrivateLocalPersistence(t *testing.T) {
	var bodies [][]byte
	deny := false
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	code := 0
	record := machines.ExecRecord{ID: id, ProjectID: project, MachineID: machine, Status: "completed", CommandSHA256: strings.Repeat("d", 64), Result: &guestexec.Result{ExecID: id, CommandSHA256: strings.Repeat("d", 64), Status: "completed", ExitCode: &code, Stdout: []byte("private-output")}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if deny {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		if len(bodies) == 1 {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
			return
		}
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"exec": record, "replayed": true})
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "exec@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	input := ExecInput{Argv: []string{"/bin/echo", "private-command"}, Env: []string{"B=2", "A=1"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024}
	if _, e := c.Exec(context.Background(), "once", project, machine, input); e == nil {
		t.Fatal("lost reply accepted")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	input.Env = []string{"A=1", "B=2"}
	if _, e := c.Exec(context.Background(), "once", project, machine, input); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("replay changed command identity")
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		raw, _ := os.ReadFile(filepath.Join(dir, entry.Name()))
		if bytes.Contains(raw, []byte("private-command")) || bytes.Contains(raw, []byte("private-output")) || bytes.Contains(raw, []byte("cHJpdmF0ZS1vdXRwdXQ=")) {
			t.Fatal("private payload persisted locally")
		}
	}
	changed := input
	changed.Argv = []string{"/bin/echo", "changed"}
	if _, e := c.Exec(context.Background(), "once", project, machine, changed); e == nil || len(bodies) != 2 {
		t.Fatal("changed named request sent")
	}
	deny = true
	if _, e := c.Exec(context.Background(), "once", project, machine, input); e == nil {
		t.Fatal("cached output bypassed authorization")
	}
}
func TestExecWaitStopsAtUncertaintyAndRejectsCrossMachineResult(t *testing.T) {
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	wrong := false
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		m := machine
		if wrong {
			m = strings.Repeat("d", 32)
		}
		json.NewEncoder(w).Encode(machines.ExecRecord{ID: id, ProjectID: project, MachineID: m, Status: "unknown"})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	if e := c.Login(context.Background(), "exec@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.WaitExec(context.Background(), project, machine, id, time.Second); e != nil || calls != 1 {
		t.Fatal("unknown outcome retried", e, calls)
	}
	wrong = true
	if _, e := c.ExecResult(context.Background(), project, machine, id); e == nil {
		t.Fatal("wrong target result accepted")
	}
}

func TestInvalidExecInputDoesNotBindRequestNameOrSend(t *testing.T) {
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"exec": machines.ExecRecord{ID: id, ProjectID: project, MachineID: machine, Status: "pending"}})
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "exec@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	for name, invalid := range map[string]ExecInput{
		"missing-argv":        {Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024},
		"relative-executable": {Argv: []string{"echo"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024},
		"relative-cwd":        {Argv: []string{"/bin/echo"}, Cwd: "tmp", TimeoutMS: 1000, MaxOutputBytes: 1024},
		"invalid-utf8":        {Argv: []string{"/bin/echo", string([]byte{255})}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024},
		"nul":                 {Argv: []string{"/bin/echo", "private\x00argument"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024},
		"duplicate-env":       {Argv: []string{"/bin/echo"}, Env: []string{"TOKEN=first", "TOKEN=second"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024},
		"timeout":             {Argv: []string{"/bin/echo"}, Cwd: "/", TimeoutMS: 30001, MaxOutputBytes: 1024},
		"output":              {Argv: []string{"/bin/echo"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 16385},
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := c.Exec(context.Background(), "correctable", project, machine, invalid); e == nil {
				t.Fatal("invalid command accepted")
			}
			if calls != 0 {
				t.Fatal("invalid command transmitted")
			}
			if _, e := os.Lstat(filepath.Join(dir, "request-exec-correctable.json")); !os.IsNotExist(e) {
				t.Fatal("invalid input bound permanent request name", e)
			}
		})
	}
	valid := ExecInput{Argv: []string{"/bin/echo", "corrected"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024}
	if _, e := c.Exec(context.Background(), "correctable", project, machine, valid); e != nil || calls != 1 {
		t.Fatal("corrected input could not reuse previously invalid name", e, calls)
	}
}
