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
		w.Write([]byte(`{"cold_recovery":{"operation_id":"accepted"}}`))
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
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.Mutate(context.Background(), "request1", "project1", "checkpoint-cold-dispose", "machine1"); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("request changed")
	}
	var body map[string]any
	if json.Unmarshal(bodies[0], &body) != nil || len(body) != 1 || body["key"] == nil {
		t.Fatal("unexpected disposal body")
	}
}
