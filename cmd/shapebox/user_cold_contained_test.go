package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func TestRunUserColdContainedRecoveryDispatch(t *testing.T) {
	var mutations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"can_manage":true}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/project1/machines/machine1/checkpoint-cold-recover-contained" || r.Header.Get("X-CSRF-Token") != "csrf" {
			t.Error("unexpected mutation scope")
			w.WriteHeader(400)
			return
		}
		var body struct {
			Key       string `json:"key"`
			Terminate bool   `json:"acknowledge_termination"`
			Discard   bool   `json:"acknowledge_target_data_loss"`
		}
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || body.Key == "" || !body.Terminate || !body.Discard {
			t.Error("missing explicit authority")
			w.WriteHeader(400)
			return
		}
		mutations.Add(1)
		w.Write([]byte(`{"cold_recovery":{
			"project_id":"project1","machine_id":"machine1","checkpoint_id":"cp","operation_id":"boot",
			"command":{"action":"machine.checkpoint.cold-recover","machine_id":"machine1","operation_id":"boot","checkpoint_cold_recovery":{"identity":{"operation_id":"boot"}}},
			"contained_recovery_command":{"operation_id":"accepted","cold":{"identity":{"operation_id":"boot"}}}
		}}`))
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Login(context.Background(), "test@example.test", "password"); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()
	args := []string{"user", "checkpoint-cold-recover-contained", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", "project1", "--machine", "machine1", "--request", "contained-attempt"}
	for _, flags := range [][]string{nil, {"--acknowledge-termination"}, {"--acknowledge-target-data-loss"}} {
		var out bytes.Buffer
		if err = run(append(append([]string{}, args...), flags...), &out); err == nil || mutations.Load() != 0 {
			t.Fatal("missing acknowledgments admitted mutation", err)
		}
	}
	var out bytes.Buffer
	if err = run(append(args, "--acknowledge-termination", "--acknowledge-target-data-loss"), &out); err != nil {
		t.Fatal(err)
	}
	if mutations.Load() != 1 || !bytes.Contains(out.Bytes(), []byte(`"accepted"`)) {
		t.Fatal("dispatch did not return accepted response")
	}
}
