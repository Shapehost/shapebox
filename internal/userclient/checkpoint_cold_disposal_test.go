package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckpointColdDisposalStableRetry(t *testing.T) {
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/v1/projects/project1/machines/machine1/checkpoint-cold-recover" {
			w.Write(bytes.Replace(coldAdmissionFixture("disposal_command"), []byte("project1"), []byte("other"), 1))
			return
		}
		if r.Method == "GET" {
			w.Write([]byte(`{"can_manage":true}`))
			return
		}
		if r.URL.Path != "/v1/projects/project1/machines/machine1/checkpoint-cold-dispose" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("scope")
		}
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, b)
		if len(bodies) == 1 {
			http.Error(w, "lost", 503)
			return
		}
		if len(bodies) == 2 {
			w.Write(coldAdmissionFixture("")) // The original boot alone cannot confirm disposal.
			return
		}
		w.Write(coldAdmissionFixture("disposal_command"))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "a@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Mutate(context.Background(), "request1", "project1", "checkpoint-cold-dispose", "machine1"); e == nil {
		t.Fatal("lost reply hidden")
	}
	if _, e := c.Mutate(t.Context(), "request1", "project1", "checkpoint-cold-dispose", "machine1"); e == nil {
		t.Fatal("incomplete disposal reply accepted")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.Mutate(context.Background(), "request1", "project1", "checkpoint-cold-dispose", "machine1"); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 3 || !bytes.Equal(bodies[0], bodies[1]) || !bytes.Equal(bodies[0], bodies[2]) {
		t.Fatal("request changed")
	}
	if data, err := c.Get(t.Context(), "project1", "checkpoint-cold-status", "machine1"); err == nil || data != nil {
		t.Fatal("foreign cold status shown")
	}
	var saved pendingRequest
	if err := c.store.read("request-request1.json", &saved); err != nil {
		t.Fatal(err)
	}
	saved.Response = coldAdmissionFixture("")
	if err := c.store.write("request-request1.json", saved); err != nil {
		t.Fatal(err)
	}
	if data, err := c.Mutate(t.Context(), "request1", "project1", "checkpoint-cold-dispose", "machine1"); err == nil || data != nil || len(bodies) != 3 {
		t.Fatal("incomplete cached response shown or mutation repeated")
	}
	var body map[string]any
	if json.Unmarshal(bodies[0], &body) != nil || len(body) != 1 || body["key"] == nil {
		t.Fatal("unexpected disposal body")
	}
}
