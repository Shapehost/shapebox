package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

func TestUserRebootCollectStatusReadOnly(t *testing.T) {
	machine, operation := strings.Repeat("a", 32), strings.Repeat("b", 32)
	var reads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "__Host-shapebox", Value: "test-cookie", Path: "/", Secure: true, HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		cookie, err := r.Cookie("__Host-shapebox")
		if err != nil || cookie.Value != "test-cookie" || r.Method != "GET" || r.URL.RequestURI() != "/v1/projects/p/machines/"+machine+"/reboot-collect/"+operation ||
			r.ContentLength != 0 || r.Header.Get("X-CSRF-Token") != "" {
			t.Error("unexpected collection status request")
			w.WriteHeader(400)
			return
		}
		switch reads.Add(1) {
		case 1, 2:
			state := "running"
			if reads.Load() == 2 {
				state = "succeeded"
			}
			fmt.Fprintf(w, `{"project_id":"p","machine_id":"%s","operation_id":"%s","status":"%s"}`, machine, operation, state)
		case 3:
			fmt.Fprint(w, `{"status":"succeeded","receipt":"private"}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Login(t.Context(), "x@y.z", "pw")
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"user", "reboot-collect-status", "--origin", server.URL, "--state-dir", dir, "--ca-file", ca}
	scope := []string{"--project", "p", "--machine", machine, "--operation", operation}
	check := func(want string, flags ...string) {
		t.Helper()
		var out bytes.Buffer
		err := run(append(base, flags...), &out)
		if want == "" {
			if err == nil || out.Len() != 0 {
				t.Fatal("invalid status read returned output")
			}
			return
		}
		expected := fmt.Sprintf(`{"project_id":"p","machine_id":"%s","operation_id":"%s","status":"%s"}`, machine, operation, want)
		if err != nil || strings.TrimSpace(out.String()) != expected {
			t.Fatalf("status %s: %v %q", want, err, out.String())
		}
	}
	for i := 0; i < len(scope); i += 2 {
		check("", append(append([]string{}, scope[:i]...), scope[i+2:]...)...)
		bad := append([]string{}, scope...)
		bad[i+1] = "../other"
		check("", bad...)
	}
	for _, flag := range []string{"--request=key", "--request=", "--generation=1", "--registration=r", "--input=file", "--input-sha256=x", "--acknowledge-storage-loss", "--acknowledge-process-loss=false", "extra"} {
		check("", append(scope, flag)...)
	}
	if reads.Load() != 0 {
		t.Fatal("invalid flags reached server")
	}
	check("running", scope...)
	check("succeeded", scope...)
	check("", scope...)
	check("", scope...)
	if reads.Load() != 4 {
		t.Fatal("status read was cached")
	}
	if files, err := filepath.Glob(filepath.Join(dir, "request-*.json")); err != nil || len(files) != 0 {
		t.Fatal("read created mutation state", err)
	}
}
