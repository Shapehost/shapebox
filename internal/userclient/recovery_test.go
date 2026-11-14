package userclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSnapshotRecoveryReadUsesProjectAuthenticatedRoute(t *testing.T) {
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.Path != "/v1/projects/project1/snapshot-recovery" || r.Method != "GET" {
			t.Error("unexpected recovery request", r.Method, r.URL.Path)
		}
		reads++
		w.Write([]byte(`{"project_id":"project1","snapshots":[],"publications":[],"restores":[]}`))
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "a@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Get(context.Background(), "project1", "snapshot-recovery", ""); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Get(context.Background(), "../foreign", "snapshot-recovery", ""); e == nil {
		t.Fatal("invalid project accepted")
	}
	if reads != 1 {
		t.Fatal(reads)
	}
}
