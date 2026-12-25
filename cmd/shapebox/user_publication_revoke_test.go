package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUserPublicationDeleteRevokeTombstoneOperation(t *testing.T) {
	const action = "publication-delete-revoke"
	id, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	var posts atomic.Int32
	var firstKey atomic.Value
	origin, dir := forkTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/project1/publications/pub1/delete-revoke" ||
			json.NewDecoder(r.Body).Decode(&body) != nil || len(body["key"]) != 64 {
			t.Error("unexpected revocation request")
			http.Error(w, "unexpected", 400)
			return
		}
		op := id
		switch posts.Add(1) {
		case 1:
			if len(body) != 2 || body["tombstone_operation_id"] != id {
				t.Error("missing tombstone binding")
			}
			firstKey.Store(body["key"])
			op = other // A valid reply for a different deletion must not be cached.
		case 2:
			if len(body) != 2 || body["tombstone_operation_id"] != id || body["key"] != firstKey.Load() {
				t.Error("retry changed the saved request")
			}
		case 3:
			if len(body) != 1 {
				t.Error("unbound request included an operation")
			}
		default:
			t.Error("unexpected extra revocation")
		}
		json.NewEncoder(w).Encode(map[string]any{"tombstone": map[string]string{
			"project_id": "project1", "publication_id": "pub1", "operation_id": op, "revoke_operation_id": "revoke",
		}})
	})
	run := func(command, request string, success bool, flags ...string) {
		t.Helper()
		args := []string{command, "--origin", origin, "--dev-loopback", "--state-dir", dir,
			"--project", "project1", "--publication", "pub1", "--request", request}
		var out bytes.Buffer
		err := userCommandInput(append(args, flags...), strings.NewReader(""), &out)
		if success {
			if err != nil || !strings.Contains(out.String(), id) {
				t.Fatalf("expected deletion %s, got %s (%v)", id, out.String(), err)
			}
		} else if err == nil || out.Len() != 0 {
			t.Fatalf("unexpected success for %s %v", command, flags)
		}
	}
	for _, bad := range []string{"", id[:31], id + "a", strings.ToUpper(id), strings.Repeat("g", 32)} {
		run(action, "invalid", false, "--tombstone-operation="+bad)
	}
	run("publication-delete", "wrong", false, "--tombstone-operation", id)
	run(action, "duplicate", false, "--tombstone-operation", id, "--tombstone-operation", other)
	if posts.Load() != 0 {
		t.Fatal("invalid flag reached the server")
	}
	run(action, "bound", false, "--tombstone-operation", id)
	run(action, "bound", false)
	run(action, "bound", false, "--tombstone-operation", other)
	run(action, "bound", true, "--tombstone-operation", id)
	run(action, "bound", true, "--tombstone-operation", id)
	if posts.Load() != 2 {
		t.Fatal("expected one retry and a cached replay")
	}
	run(action, "plain", true)
	run(action, "plain", false, "--tombstone-operation", id)
	if posts.Load() != 3 {
		t.Fatal("expected one unbound revocation")
	}
}
