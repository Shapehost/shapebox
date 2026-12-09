package main

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestUserExecInvalidIntervalCannotSubmitCommand(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		requests.Add(1)
		w.WriteHeader(202)
		w.Write([]byte(`{"exec":{"id":"cccccccccccccccccccccccccccccccc","project_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","machine_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}`))
	}))
	defer server.Close()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	c, e := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Login(context.Background(), "test@example.test", "password"); e != nil {
		c.Close()
		t.Fatal(e)
	}
	c.Close()
	for _, interval := range []string{"0s", "31s"} {
		var out bytes.Buffer
		e = userCommandInput([]string{"exec", "--command-stdin", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", strings.Repeat("a", 32), "--machine", strings.Repeat("b", 32), "--request", "attempt", "--interval", interval}, strings.NewReader(`{"argv":["/bin/echo","private-command"]}`), &out)
		if e == nil || !strings.Contains(e.Error(), "interval") || requests.Load() != 0 || out.Len() != 0 {
			t.Fatal("invalid wait configuration admitted execution", e, requests.Load(), out.String())
		}
	}
}
