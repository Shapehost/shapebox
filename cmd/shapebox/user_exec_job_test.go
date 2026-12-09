package main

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func TestUserExecJobCommands(t *testing.T) {
	project, machine, job := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	record := `{"id":"` + job + `","project_id":"` + project + `","machine_id":"` + machine + `","command_sha256":"` + strings.Repeat("d", 64) + `","state":"%s","cancel_requested":%s,"max_runtime_ms":600000}`
	var requests atomic.Int32
	var started []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		requests.Add(1)
		base := "/v1/projects/" + project + "/machines/" + machine + "/exec-jobs"
		switch {
		case r.Method == "POST" && r.URL.Path == base:
			started, _ = io.ReadAll(r.Body)
			w.WriteHeader(202)
			w.Write([]byte(`{"job":` + strings.Replace(strings.Replace(record, "%s", "pending", 1), "%s", "false", 1) + `,"replayed":false}`))
		case r.Method == "GET" && r.URL.Path == base+"/"+job:
			w.Write([]byte(strings.Replace(strings.Replace(record, "%s", "exited", 1), "%s", "false", 1)))
		case r.Method == "POST" && r.URL.Path == base+"/"+job+"/cancel":
			w.WriteHeader(202)
			w.Write([]byte(strings.Replace(strings.Replace(record, "%s", "running", 1), "%s", "true", 1)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	os.Chmod(dir, 0700)
	c, e := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	c.Close()
	common := []string{"--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", project, "--machine", machine}
	run := func(stdin string, args ...string) (string, error) {
		var out bytes.Buffer
		e := userCommandInput(append(args, common...), strings.NewReader(stdin), &out)
		return out.String(), e
	}
	// Invalid combinations never reach the server.
	for _, bad := range [][]string{
		{"exec-job-start", "--request", "r"},
		{"exec-job-start", "--command-stdin"},
		{"exec-job-status"},
		{"exec-job-cancel", "--job", job, "--wait"},
		{"exec-job-wait", "--job", job, "--interval", "31s"},
		{"exec-job-status", "--job", job, "--command-stdin"},
	} {
		if _, e := run(`{"argv":["/bin/true"]}`, bad...); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, e := run(`{"argv":["/bin/true"],"timeout_ms":1000}`, "exec-job-start", "--command-stdin", "--request", "bad"); e == nil {
		t.Fatal("unknown JSON field accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("invalid command contacted the server")
	}
	out, e := run(`{"argv":["/usr/bin/apt-get","install","-y","pkg"],"max_runtime_ms":1800000}`, "exec-job-start", "--command-stdin", "--request", "install", "--wait", "--interval", "1s")
	if e != nil || !strings.Contains(out, `"state": "exited"`) {
		t.Fatal(e, out)
	}
	var body map[string]any
	if json.Unmarshal(started, &body) != nil || body["max_runtime_ms"].(float64) != 1800000 || body["tail_bytes"].(float64) != 4096 || body["cwd"] != "/" {
		t.Fatalf("defaults: %s", started)
	}
	if out, e = run("", "exec-job-cancel", "--job", job); e != nil || !strings.Contains(out, `"cancel_requested": true`) {
		t.Fatal(e, out)
	}
	if out, e = run("", "exec-job-status", "--job", job); e != nil || !strings.Contains(out, `"state": "exited"`) {
		t.Fatal(e, out)
	}
}
