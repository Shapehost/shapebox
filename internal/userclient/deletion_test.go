package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMachineAdmissionIdentity(t *testing.T) {
	for _, action := range []string{"stop", "delete"} {
		field, other := "stop", "deletion"
		if action == "delete" {
			field, other = other, field
		}
		good := fmt.Sprintf(`{"%s":{"machine_id":"m","operation_id":"op","create_operation_id":"create"},"replayed":false}`, field)
		if !validMachineAdmission("p", action, "m", []byte(good), nil) {
			t.Fatal(action, "valid admission rejected")
		}
		for _, bad := range []string{
			strings.Replace(good, field, other, 1),
			strings.Replace(good, "false", "null", 1),
			strings.Replace(good, `"m"`, `"foreign"`, 1),
			strings.Replace(good, `"op"`, `"create"`, 1),
			strings.Replace(good, `"op"`, `"../other"`, 1),
			strings.Replace(good, `"op"`, `null`, 1),
			strings.Replace(good, `"operation_id":"op",`, "", 1),
			strings.Replace(good, `"operation_id"`, `"OPERATION_ID":"other","operation_id"`, 1),
			strings.Replace(good, `"create"`, `""`, 1),
		} {
			if validMachineAdmission("p", action, "m", []byte(bad), nil) {
				t.Fatalf("%s accepted %s", action, bad)
			}
		}
	}
}

func TestMachineDeleteRetryReplayAndWatch(t *testing.T) {
	const accepted = `{"deletion":{"machine_id":"m","operation_id":"remove","create_operation_id":"create"},"replayed":true}`
	foreign := strings.Replace(accepted, `"m"`, `"foreign"`, 1)
	var posts atomic.Int32
	var allowed, deleted atomic.Bool
	bodies := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/login":
			loginResponse(w)
		case "POST /v1/projects/p/machines/m/delete":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			count := posts.Add(1)
			if count > 2 {
				t.Error("unexpected repost")
				w.WriteHeader(500)
				return
			}
			bodies <- string(body)
			w.WriteHeader(http.StatusAccepted)
			if count == 1 {
				fmt.Fprint(w, foreign)
				return
			}
			fmt.Fprint(w, accepted)
		case "GET /v1/projects/p/machine-templates":
			fmt.Fprintf(w, `{"can_manage":%t}`, allowed.Load())
		case "GET /v1/projects/p/operations/remove":
			status := "running"
			if deleted.Load() {
				status = "succeeded"
			}
			fmt.Fprintf(w, `{"ProjectID":"p","ID":"remove","Status":%q}`, status)
		case "GET /v1/projects/p/operations/remove/events":
			w.Header().Set("Content-Type", "text/event-stream")
			deleted.Store(true)
			fmt.Fprint(w, eventFixture("p", "remove", 0))
		case "GET /v1/projects/p/machines":
			switch r.URL.Query().Get("view") {
			case "active":
				if deleted.Load() {
					fmt.Fprint(w, `{"machines":[]}`)
					return
				}
				fmt.Fprint(w, `{"machines":[{"id":"m","project_id":"p","desired_state":"deleted","observed_state":"stopped","lifecycle_operation_id":"remove"}]}`)
			case "history":
				if !deleted.Load() {
					t.Error("premature history check")
				}
				fmt.Fprint(w, `{"machines":[{"id":"m","project_id":"p","observed_state":"deleted"}]}`)
			default:
				t.Error(r.URL)
			}
		default:
			t.Error(r.Method, r.URL)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Login(ctx, "user@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	remove := func() (json.RawMessage, error) { return c.Mutate(ctx, "cleanup", "p", "delete", "m") }
	if data, err := remove(); err == nil || data != nil || !strings.Contains(err.Error(), "retry the same request name") {
		t.Fatal(string(data), err)
	}
	var pending pendingRequest
	const file = "request-cleanup.json"
	if err := c.store.read(file, &pending); err != nil || len(pending.Response) != 0 || pending.Rejection != nil || posts.Load() != 1 || string(pending.Body) != <-bodies {
		t.Fatal("request not retained for retry", err)
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	if data, err := remove(); err != nil || string(data) != accepted || posts.Load() != 2 || string(pending.Body) != <-bodies {
		t.Fatal("retry changed", string(data), err)
	}
	var denied *APIError
	if data, err := remove(); data != nil || !errors.As(err, &denied) || denied.Status != 403 {
		t.Fatal("unauthorized replay", err)
	}
	allowed.Store(true)
	data, err := remove()
	if err != nil || string(data) != accepted {
		t.Fatal("replay", err)
	}
	var reply struct {
		Deletion struct {
			Operation string `json:"operation_id"`
		} `json:"deletion"`
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		t.Fatal(err)
	}
	inventory := func(view, expected string) {
		t.Helper()
		rows, err := c.MachineInventory(ctx, "p", view, "", 100, false)
		if err != nil || !strings.Contains(string(rows), expected) {
			t.Fatal(view, string(rows), err)
		}
	}
	inventory("active", `"observed_state":"stopped"`)
	var snapshots []string
	err = c.Watch(ctx, "p", reply.Deletion.Operation, time.Second, func(raw json.RawMessage) error {
		var snapshot struct{ Status string }
		if err := json.Unmarshal(raw, &snapshot); err != nil {
			return err
		}
		snapshots = append(snapshots, snapshot.Status)
		return nil
	})
	if err != nil || strings.Join(snapshots, ",") != "running,succeeded" {
		t.Fatal(snapshots, err)
	}
	inventory("active", `"machines":[]`)
	inventory("history", `"observed_state":"deleted"`)
	pending.Response = json.RawMessage(foreign)
	if err := c.store.write(file, pending); err != nil {
		t.Fatal(err)
	}
	if data, err := remove(); err == nil || data != nil || posts.Load() != 2 {
		t.Fatal("invalid cached admission exposed or reposted", err)
	}
}
