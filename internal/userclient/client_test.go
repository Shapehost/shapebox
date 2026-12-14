package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func privateDir(t *testing.T) string {
	t.Helper()
	p, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}
func loginResponse(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "secret-cookie", Path: "/", HttpOnly: true})
	json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user1"}, "csrf": "secret-csrf", "expires_at": time.Now().Add(time.Hour)})
}
func openTest(t *testing.T, origin, dir string) *Client {
	t.Helper()
	c, e := Open(Config{Origin: origin, StateDirectory: dir, DevLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}
func TestLostMutationReplyReusesDurableBodyAfterRestart(t *testing.T) {
	var bodies [][]byte
	var origin string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			w.Write([]byte(`{"can_manage":true}`))
			return
		}
		if r.Header.Get("Origin") != origin {
			t.Error("missing origin")
		}
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if cookie, e := r.Cookie("shapebox-dev"); e != nil || cookie.Value != "secret-cookie" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("missing authentication")
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, body)
		if len(bodies) == 1 {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
			return
		}
		w.Write([]byte(`{"machine":{"id":"machine1","project_id":"project1","template_id":"template1","operation_id":"op1","current_operation_id":"op1"}}`))
	}))
	defer server.Close()
	origin = server.URL
	dir := privateDir(t)
	c := openTest(t, origin, dir)
	if e := c.Login(context.Background(), "a@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Mutate(context.Background(), "create-a", "project1", "create", "template1"); e == nil {
		t.Fatal("lost reply accepted")
	}
	c.Close()
	c = openTest(t, origin, dir)
	result, e := c.Mutate(context.Background(), "create-a", "project1", "create", "template1")
	if e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("retry changed exact bytes")
	}
	if !strings.Contains(string(result), "machine1") {
		t.Fatal("result missing")
	}
	if _, e = c.Mutate(context.Background(), "create-a", "project1", "create", "template2"); e == nil {
		t.Fatal("changed request accepted")
	}
	if _, e = c.Mutate(context.Background(), "create-a", "project1", "create", "template1"); e != nil || len(bodies) != 2 {
		t.Fatal("completed replay retransmitted", e)
	}
	data, e := os.ReadFile(filepath.Join(dir, "session.json"))
	if e != nil || !bytes.Contains(data, []byte("secret-cookie")) {
		t.Fatal("session not persisted")
	}
	info, _ := os.Stat(filepath.Join(dir, "session.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("session mode")
	}
}
func TestOriginAndStateSafety(t *testing.T) {
	for _, cfg := range []Config{{Origin: "http://example.test", DevLoopback: true}, {Origin: "http://localhost", DevLoopback: true}, {Origin: "http://127.0.0.1"}, {Origin: "https://a.test/path"}, {Origin: "https://user:secret@a.test"}} {
		cfg.StateDirectory = privateDir(t)
		if c, e := Open(cfg); e == nil {
			c.Close()
			t.Fatal("unsafe origin accepted", cfg.Origin)
		}
	}
	dir := privateDir(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "session.json")); err != nil {
		t.Fatal(err)
	}
	if c, e := Open(Config{Origin: "https://example.test", StateDirectory: dir}); e == nil {
		c.Close()
		t.Fatal("symlink session accepted")
	}
	dir = privateDir(t)
	session := filepath.Join(dir, "session.json")
	if err := os.WriteFile(session, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	// A restrictive umask can turn WriteFile(..., 0644) into a valid
	// private file. Set the exact test modes without changing process state.
	for _, mode := range []os.FileMode{0640, 0604, 0644} {
		if err := os.Chmod(session, mode); err != nil {
			t.Fatal(err)
		}
		if c, e := Open(Config{Origin: "https://example.test", StateDirectory: dir}); e == nil {
			c.Close()
			t.Fatalf("session mode %04o accepted", mode)
		}
	}
	// The same file must open once its permissions are corrected.
	if err := os.Chmod(session, 0600); err != nil {
		t.Fatal(err)
	}
	c, e := Open(Config{Origin: "https://example.test", StateDirectory: dir})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if another, e := Open(Config{Origin: "https://example.test", StateDirectory: dir}); e == nil {
		another.Close()
		t.Fatal("concurrent state writer accepted")
	}
}
func TestAuthorizationFailurePreservesRequestButClearsRejectedSession(t *testing.T) {
	denied := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if denied {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "x@y.z", "pw"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Mutate(context.Background(), "stop-a", "p1", "stop", "m1"); e == nil {
		t.Fatal("denial ignored")
	}
	var before pendingRequest
	if e := c.store.read("request-stop-a.json", &before); e != nil {
		t.Fatal(e)
	}
	if c.session.Cookie == "" {
		t.Fatal("project denial cleared entire session")
	}
	denied = true
	if _, e := c.Mutate(context.Background(), "stop-a", "p1", "stop", "m1"); e == nil {
		t.Fatal("session denial ignored")
	}
	if c.session.Cookie != "" {
		t.Fatal("rejected session retained")
	}
	var after pendingRequest
	c.store.read("request-stop-a.json", &after)
	if !bytes.Equal(before.Body, after.Body) {
		t.Fatal("auth error lost request identity")
	}
}
func TestRedirectNeverForwardsSessionAndWatchBounded(t *testing.T) {
	targetCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls++; w.Write([]byte(`{}`)) }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		http.Redirect(w, r, target.URL, 302)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	if e := c.Login(context.Background(), "x@y.z", "pw"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Get(context.Background(), "", "projects", ""); e == nil {
		t.Fatal("redirect accepted")
	}
	if targetCalls != 0 {
		t.Fatal("redirect leaked request")
	}
	if e := c.Watch(context.Background(), "p1", "op1", time.Second, func(json.RawMessage) error { return nil }); e == nil {
		t.Fatal("unbounded watch accepted")
	}
}
func TestOperationTerminalAndCanceledWatch(t *testing.T) {
	state := "failed"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"ProjectID": "p1", "ID": "op1", "Status": state})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	c.Login(context.Background(), "x@y.z", "pw")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls := 0
	if e := c.Watch(ctx, "p1", "op1", time.Second, func(json.RawMessage) error { calls++; return nil }); e == nil || calls != 1 {
		t.Fatal("failed operation reported success")
	}
	state = "pending"
	ctx2, cancel2 := context.WithCancel(ctx)
	e := c.Watch(ctx2, "p1", "op1", time.Second, func(json.RawMessage) error { cancel2(); return nil })
	if !errors.Is(e, context.Canceled) {
		t.Fatal("watch cancellation lost", e)
	}
}

func TestUnsafeFIFOAndPendingSaveFailBeforeMutation(t *testing.T) {
	dir := privateDir(t)
	if e := unix.Mkfifo(filepath.Join(dir, "session.json"), 0600); e != nil {
		t.Fatal(e)
	}
	if c, e := Open(Config{Origin: "https://example.test", StateDirectory: dir}); e == nil {
		c.Close()
		t.Fatal("FIFO session accepted")
	}
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		posts++
		w.Write([]byte(`{}`))
	}))
	defer server.Close()
	dir = privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "x@y.z", "pw"); e != nil {
		t.Fatal(e)
	}
	if e := unix.Mkfifo(filepath.Join(dir, "request-first.json.pending"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Mutate(context.Background(), "first", "p1", "create", "t1"); e == nil {
		t.Fatal("unsafe pending accepted")
	}
	if posts != 0 {
		t.Fatal("mutation sent before durable save")
	}
}
func TestTLSCustomCATrustAndWrongTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "__Host-shapebox", Value: "tls-secret", Path: "/", HttpOnly: true, Secure: true})
		json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user1"}, "csrf": "csrf-secret", "expires_at": time.Now().Add(time.Hour)})
	}))
	defer server.Close()
	untrusted, e := Open(Config{Origin: server.URL, StateDirectory: privateDir(t)})
	if e != nil {
		t.Fatal(e)
	}
	defer untrusted.Close()
	if e = untrusted.Login(context.Background(), "x@y.z", "pw"); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	ca := filepath.Join(privateDir(t), "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	trusted, e := Open(Config{Origin: server.URL, StateDirectory: privateDir(t), CAFile: ca})
	if e != nil {
		t.Fatal(e)
	}
	defer trusted.Close()
	if e = trusted.Login(context.Background(), "x@y.z", "pw"); e != nil {
		t.Fatal("custom CA rejected", e)
	}
	wrongName := "https://localhost:" + strings.Split(server.URL, ":")[2]
	wrong, e := Open(Config{Origin: wrongName, StateDirectory: privateDir(t), CAFile: ca})
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Close()
	if e = wrong.Login(context.Background(), "x@y.z", "pw"); e == nil {
		t.Fatal("hostname mismatch accepted")
	}
}
func TestSessionRedactionExpiryAndCompletedReplayAuthorization(t *testing.T) {
	allow := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			loginResponse(w)
		case "/v1/session":
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user1", "email": "x@y.z"}, "csrf": "renewed-csrf", "expires_at": time.Now().Add(time.Hour)})
		case "/v1/projects/p1/machine-templates":
			json.NewEncoder(w).Encode(map[string]bool{"can_manage": allow})
		default:
			w.Write([]byte(`{"machine":{"id":"m1","project_id":"p1","template_id":"t1","operation_id":"create","current_operation_id":"create"}}`))
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	if e := c.Login(context.Background(), "x@y.z", "pw"); e != nil {
		t.Fatal(e)
	}
	data, e := c.Session(context.Background())
	if e != nil || bytes.Contains(data, []byte("csrf")) || bytes.Contains(data, []byte("cookie")) {
		t.Fatal("session output exposed bearer material", e)
	}
	if c.session.CSRF != "renewed-csrf" {
		t.Fatal("csrf not refreshed")
	}
	if _, e = c.Mutate(context.Background(), "a", "p1", "create", "t1"); e != nil {
		t.Fatal(e)
	}
	allow = false
	if _, e = c.Mutate(context.Background(), "a", "p1", "create", "t1"); e == nil {
		t.Fatal("completed replay bypassed current project authority")
	}
	c.session.ExpiresAt = time.Now().Add(-time.Second)
	if _, e = c.Get(context.Background(), "", "projects", ""); e == nil {
		t.Fatal("expired session used")
	}
}
