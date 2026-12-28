package userclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSnapshotRecoveryReadUsesProjectAuthenticatedRoute(t *testing.T) {
	reads := 0
	cursor := strings.Repeat("a", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.Path != "/v1/projects/project1/snapshot-recovery" || r.Method != "GET" {
			t.Error("unexpected recovery request", r.Method, r.URL.Path)
		}
		want := "restore_page=1"
		if reads > 0 {
			want += "&restore_before=" + cursor
		}
		if r.URL.RawQuery != want {
			t.Errorf("query %q, want %q", r.URL.RawQuery, want)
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
	if _, e := c.Get(t.Context(), "project1", "snapshot-recovery", cursor); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{cursor[:31], strings.ToUpper(cursor), cursor + "&restore_page=0"} {
		if _, e := c.Get(t.Context(), "project1", "snapshot-recovery", bad); e == nil {
			t.Fatal("invalid cursor accepted", bad)
		}
	}
	if reads != 2 {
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

func TestSnapshotRecoveryCursorBinding(t *testing.T) {
	first, last := strings.Repeat("a", 32), strings.Repeat("b", 32)
	rows := fmt.Sprintf(`[{"machine_id":"m1","publication_id":"p1","operation_id":%q},{"machine_id":"m2","publication_id":"p2","operation_id":%q}]`, first, last)
	for _, tc := range []struct {
		name, rows, cursor, before string
		valid                      bool
	}{
		{"oldest", rows, fmt.Sprintf("%q", first), "", true},
		{"newest", rows, fmt.Sprintf("%q", last), "", false},
		{"empty", "[]", fmt.Sprintf("%q", first), "", false},
		{"invalid", strings.Replace(rows, first, "short", 1), `"short"`, "", false},
		{"null", rows, "null", "", false},
		{"duplicate", rows, fmt.Sprintf(`%q,"next_restore_before":%q`, last, first), "", false},
		{"repeated", rows, fmt.Sprintf("%q", first), first, false},
		{"inclusive", rows, fmt.Sprintf("%q", first), last, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"project_id":"p","snapshots":[],"publications":[],"restores":%s,"next_restore_before":%s}`, tc.rows, tc.cursor)
			if validSnapshotRead([]byte(raw), "snapshot-recovery", "p", tc.before) != tc.valid {
				t.Fatal("unexpected cursor validation")
			}
		})
	}
}

func TestSnapshotRecoveryLegacyServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.RawQuery != "" {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"query_not_supported"}`)
			return
		}
		fmt.Fprint(w, `{"project_id":"p","snapshots":[],"publications":[],"restores":[]}`)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if err := c.Login(t.Context(), "a@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(t.Context(), "p", "snapshot-recovery", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(t.Context(), "p", "snapshot-recovery", strings.Repeat("a", 32)); err == nil {
		t.Fatal("cursor silently discarded")
	}
}

func TestSnapshotRecoveryPageBound(t *testing.T) {
	row := `{"machine_id":"m","operation_id":"o","publication_id":"p"}`
	raw := `{"project_id":"p","snapshots":[],"publications":[],"restores":[` + strings.Repeat(row+",", 1024) + row + "]}"
	if validSnapshotRead([]byte(raw), "snapshot-recovery", "p", "") {
		t.Fatal("oversized page accepted")
	}
}
