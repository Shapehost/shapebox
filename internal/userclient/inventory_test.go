package userclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMachineInventoryPages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.Path != "/v1/projects/project/machines" || r.Method != "GET" {
			t.Error(r.Method, r.URL.Path)
		}
		switch r.URL.RawQuery {
		case "limit=100&view=all", "limit=1&view=history":
			fmt.Fprint(w, `{"machines":[{"id":"a","project_id":"project","observed_state":"deleted"}],"next_after":"a"}`)
		case "after=a&limit=1&view=active":
			fmt.Fprint(w, `{"machines":[{"id":"a","project_id":"project","observed_state":"running"}],"next_after":"a"}`)
		case "after=a&limit=100&view=all":
			fmt.Fprint(w, `{"machines":[{"id":"b","project_id":"project","observed_state":"running"}]}`)
		default:
			t.Error(r.URL.RawQuery)
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	ctx := context.Background()
	if err := c.Login(ctx, "admin@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	all, err := c.Get(ctx, "project", "machines", "")
	if err != nil || string(all) != `{"machines":[{"id":"a","project_id":"project","observed_state":"deleted"},{"id":"b","project_id":"project","observed_state":"running"}]}` {
		t.Fatal(string(all), err)
	}
	page, err := c.MachineInventory(ctx, "project", "history", "", 1, true)
	if err != nil || string(page) != `{"machines":[{"id":"a","project_id":"project","observed_state":"deleted"}],"next_after":"a"}` {
		t.Fatal(string(page), err)
	}
	if _, err = c.MachineInventory(ctx, "project", "active", "a", 1, true); err == nil {
		t.Fatal("non-advancing cursor accepted")
	}
}

func TestMachineInventoryRejectsMixedScopeAndInvalidFinalPage(t *testing.T) {
	const validRow = `{"id":"b","project_id":"project","observed_state":"running"}`
	for name, last := range map[string]string{
		"foreign project":       `{"machines":[{"id":"b","project_id":"other","observed_state":"running"}]}`,
		"missing project":       `{"machines":[{"id":"b","observed_state":"running"}]}`,
		"history in active":     `{"machines":[{"id":"b","project_id":"project","observed_state":"deleted"}]}`,
		"duplicate cursor":      `{"machines":[{"id":"1","project_id":"project","observed_state":"running"}]}`,
		"invalid initial":       `{"machines":[{"id":"_invalid","project_id":"project","observed_state":"running"}]}`,
		"null continuation":     `{"machines":[` + validRow + `],"next_after":null}`,
		"repeated page":         `{"machines":[],"machines":[` + validRow + `]}`,
		"repeated continuation": `{"machines":[` + validRow + `],"next_after":"wrong","NEXT_AFTER":""}`,
		"repeated project":      `{"machines":[{"id":"b","project_id":"other","project_\u0069d":"project","observed_state":"running"}]}`,
		"repeated observation":  `{"machines":[{"id":"b","project_id":"project","observed_state":"deleted","OBSERVED_STATE":"running"}]}`,
		"repeated hold":         `{"machines":[{"id":"b","project_id":"project","observed_state":"running","checkpoint_held":true,"checkpoint_held":false}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				if r.URL.Query().Get("after") == "" {
					fmt.Fprint(w, `{"machines":[{"id":"1","project_id":"project","desired_state":"deleted","observed_state":"running","checkpoint_held":true}],"next_after":"1"}`)
					return
				}
				fmt.Fprint(w, last)
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			defer c.Close()
			ctx := context.Background()
			if err := c.Login(ctx, "admin@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if got, err := c.MachineInventory(ctx, "project", "active", "", 1, true); err != nil || !strings.Contains(string(got), `"checkpoint_held":true`) {
				t.Fatal("pending deletion missing", err)
			}
			if got, err := c.MachineInventory(ctx, "project", "active", "", 1, false); err == nil || got != nil {
				t.Fatal("partial or invalid inventory returned")
			}
			if got, err := c.MachineInventory(ctx, "project", "active", "1", 1, true); err == nil || got != nil {
				t.Fatal("invalid final page returned")
			}
		})
	}
}

func TestMachineInventoryPreservesStalenessAndReservations(t *testing.T) {
	const page = `{"machines":[{"id":"m","project_id":"p","desired_state":"running","observed_state":"running","runtime_current":false,"checkpoint_held":true,"cold_source_held":true}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.Path != "/v1/projects/p/machines" || r.URL.Query().Get("view") != "active" {
			t.Error(r.URL)
		}
		fmt.Fprint(w, page)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	ctx := context.Background()
	if err := c.Login(ctx, "admin@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	for _, single := range []bool{false, true} {
		got, err := c.MachineInventory(ctx, "p", "active", "", 100, single)
		if err != nil || string(got) != page {
			t.Fatal("inventory lost evidence", single, string(got), err)
		}
	}
}
