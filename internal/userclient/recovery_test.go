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

func TestSnapshotReadWithholdsMismatchedResults(t *testing.T) {
	for _, tc := range []struct{ resource, id, good, bad string }{
		{"snapshot", "s", `{"project_id":"p","id":"s"}`, `{"project_id":"p","id":"other"}`},
		{"snapshots", "", `{"snapshots":[{"project_id":"p","id":"s"}]}`, `{"snapshots":[{"project_id":"p","id":"s"},{"project_id":"foreign","id":"other"}]}`},
		{"snapshot-recovery", "", `{"project_id":"p","snapshots":[{"snapshot":{"project_id":"p","id":"s"}}],"publications":[{"publication":{"project_id":"p","id":"pub"}}],"restores":[{"operation_id":"op","publication_id":"pub","machine_id":"fork"}]}`, `{"project_id":"p","snapshots":[],"publications":[{"publication":{"project_id":"foreign","id":"pub"}}],"restores":[]}`},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				w.Write([]byte(tc.bad))
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			ctx := context.Background()
			if err := c.Login(ctx, "user@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if got, err := c.Get(ctx, "p", tc.resource, tc.id); err == nil || got != nil {
				t.Fatal("mismatched data exposed")
			}
			if !validSnapshotRead([]byte(tc.good), tc.resource, "p", tc.id) {
				t.Fatal("valid response rejected")
			}
		})
	}
}
