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

func TestRunUserCheckpointCollectDispatch(t *testing.T) {
	var mutations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"can_manage":true}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/project1/checkpoints/checkpoint1/collect" || r.Header.Get("X-CSRF-Token") != "csrf" {
			t.Error("unexpected mutation scope")
			w.WriteHeader(400)
			return
		}
		var body struct {
			Key string `json:"key"`
		}
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || body.Key == "" {
			t.Error("missing explicit authority")
			w.WriteHeader(400)
			return
		}
		mutations.Add(1)
		w.Write([]byte(`{"checkpoint":{"id":"accepted"}}`))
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
	args := []string{"user", "checkpoint-collect", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", "project1", "--checkpoint", "checkpoint1", "--request", "collect-attempt"}
	var out bytes.Buffer
	if err = run(args, &out); err != nil {
		t.Fatal(err)
	}
	if mutations.Load() != 1 || !bytes.Contains(out.Bytes(), []byte(`"accepted"`)) {
		t.Fatal("dispatch did not return accepted response")
	}
}
