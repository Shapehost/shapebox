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

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestFileLostReplyStableIdentityWithoutPrivateLocalPersistence(t *testing.T) {
	var bodies [][]byte
	deny := false
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	record := machines.FileRecord{ID: id, ProjectID: project, MachineID: machine, Status: "pending", CommandSHA256: strings.Repeat("d", 64)}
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
		json.NewEncoder(w).Encode(map[string]any{"file": record, "replayed": true})
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "file@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	input := FileInput{Action: guestfile.ActionPut, Name: "sample", Size: len("private-command"), Data: []byte("private-command"), ContentSHA256: guestfile.ContentHash([]byte("private-command")), TimeoutMS: 1000}
	if _, e := c.File(context.Background(), "once", project, machine, input); e == nil {
		t.Fatal("lost reply accepted")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	if _, e := c.File(context.Background(), "once", project, machine, input); e != nil {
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
	changed.Name = "other"
	if _, e := c.File(context.Background(), "once", project, machine, changed); e == nil || len(bodies) != 2 {
		t.Fatal("changed named request sent")
	}
	deny = true
	if _, e := c.File(context.Background(), "once", project, machine, input); e == nil {
		t.Fatal("cached output bypassed authorization")
	}
}

func TestFileInvalidInputDoesNotBindOrSend(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		w.WriteHeader(500)
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "file@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	for _, in := range []FileInput{
		{Action: guestfile.ActionGet, Name: "../escape", TimeoutMS: 1000},
		{Action: guestfile.ActionGet, Name: "sample", TimeoutMS: 0},
		{Action: guestfile.ActionPut, Name: "sample", TimeoutMS: 1000, Data: []byte("private-payload"), Size: 1, ContentSHA256: guestfile.ContentHash(nil)},
	} {
		if _, e := c.File(context.Background(), "invalid", strings.Repeat("a", 32), strings.Repeat("b", 32), in); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if calls != 0 {
		t.Fatal("invalid input sent")
	}
	if _, e := os.Stat(filepath.Join(dir, "request-file-invalid.json")); !os.IsNotExist(e) {
		t.Fatal("invalid input bound identity")
	}
}
