package userclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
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
		case "limit=100&view=all", "limit=1&view=history", "after=a&limit=1&view=active":
			fmt.Fprint(w, `{"machines":[{"id":"a"}],"next_after":"a"}`)
		case "after=a&limit=100&view=all":
			fmt.Fprint(w, `{"machines":[{"id":"b"}]}`)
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
	if err != nil || string(all) != `{"machines":[{"id":"a"},{"id":"b"}]}` {
		t.Fatal(string(all), err)
	}
	page, err := c.MachineInventory(ctx, "project", "history", "", 1, true)
	if err != nil || string(page) != `{"machines":[{"id":"a"}],"next_after":"a"}` {
		t.Fatal(string(page), err)
	}
	if _, err = c.MachineInventory(ctx, "project", "active", "a", 1, true); err == nil {
		t.Fatal("non-advancing cursor accepted")
	}
}
