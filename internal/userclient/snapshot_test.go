package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var workflowAdmissions = map[string]string{
	"publication-cancel":        `{"publication":{"id":"target1","project_id":"project1","operation_id":"original","cancel_operation_id":"op"}}`,
	"publication-delete":        `{"tombstone":{"publication_id":"target1","project_id":"project1","operation_id":"op"}}`,
	"publication-delete-revoke": `{"tombstone":{"publication_id":"target1","project_id":"project1","operation_id":"original","revoke_operation_id":"op"}}`,
	"publication-restore-abort": `{"abort":{"command":{"restore_project_id":"project1","machine_id":"target1","operation_id":"original"},"abort":{"abort_operation_id":"op","spec":{"restore":{"operation_id":"original","project_id":"project1","identity":{"machine_id":"target1"}}}}}}`,
	"create":                    `{"machine":{"id":"m","project_id":"project1","template_id":"target1","operation_id":"op","current_operation_id":"op"}}`,
	"start":                     `{"machine":{"id":"target1","project_id":"project1","operation_id":"original","current_operation_id":"op"}}`,
	"snapshot-create":           `{"snapshot":{"id":"s","project_id":"project1","source_machine_id":"target1","create_operation_id":"op","command":{"project_id":"project1","action":"create","source_machine_id":"target1","snapshot_id":"s","operation_id":"op"}}}`,
	"snapshot-delete":           `{"operation":{"action":"delete","snapshot_id":"target1","operation_id":"op","command":{"project_id":"project1","action":"delete","snapshot_id":"target1","operation_id":"op"}}}`,
	"snapshot-publish":          `{"publication":{"id":"pub","project_id":"project1","snapshot_id":"target1","operation_id":"op"}}`,
	"snapshot-restore":          `{"machine":{"id":"fork","project_id":"project1","operation_id":"op","current_operation_id":"op"},"fork_disclosure":{"version":1}}`,
	"publication-restore":       `{"machine":{"id":"fork","project_id":"project1","operation_id":"op","current_operation_id":"op"}}`,
}

func TestConcurrentFreshLaunch(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if posts.Add(1) == 1 {
			close(entered)
			<-release
		}
		io.WriteString(w, `{"replayed":false,`+workflowAdmissions["create"][1:])
	}))
	defer srv.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	c := openTest(t, srv.URL, privateDir(t))
	if err := c.Login(t.Context(), "a@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.FreshLaunch(t.Context(), "shared", "project1", "create", "target1"); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("no launch", err)
	case <-time.After(5 * time.Second):
		t.Fatal("launch timeout")
	}
	if _, err := c.Mutate(t.Context(), "shared", "project1", "create", "target1"); err == nil || posts.Load() != 1 {
		t.Fatal("raced the fresh launch")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFreshLaunchRequiresNewRequestAndExplicitDecision(t *testing.T) {
	for _, action := range []string{"create", "start", "snapshot-restore", "resume"} {
		t.Run(action, func(t *testing.T) {
			body := workflowAdmissions[action]
			if action == "resume" {
				body = checkpointAdmissionFixture(action)
			}
			var env map[string]json.RawMessage
			if err := json.Unmarshal([]byte(body), &env); err != nil {
				t.Fatal(err)
			}
			delete(env, "replayed")
			rest, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			var posts atomic.Int32
			replies := []string{
				`"replayed":false,`, `"replayed":true,`, "", `"replayed":null,`,
				`"replayed":true,"replayed":false,`, `"Replayed":false,`, `"replayed":"false",`,
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				if r.Method == "GET" {
					io.WriteString(w, `{"can_manage":true}`)
					return
				}
				i := int(posts.Add(1)) - 1
				if i >= len(replies) {
					http.Error(w, "pending", 503)
					return
				}
				io.WriteString(w, "{"+replies[i]+string(rest[1:]))
			}))
			defer srv.Close()
			c := openTest(t, srv.URL, privateDir(t))
			if err := c.Login(t.Context(), "a@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			call := func(name string) (json.RawMessage, error) {
				return c.FreshLaunch(t.Context(), name, "project1", action, "target1")
			}
			for i, name := range []string{"new", "replay", "absent", "null", "duplicate", "alias", "string", "lost"} {
				raw, err := call(name)
				if (err == nil) != (i == 0) || (len(raw) > 0) != (i == 0) {
					t.Fatalf("%s: unexpected launch response %s err=%v", name, raw, err)
				}
				if raw, err = call(name); err == nil || len(raw) > 0 || int(posts.Load()) != i+1 {
					t.Fatalf("%s: reused retained state or repeated POST", name)
				}
			}
			// A refused replay is still available for authorized reconciliation.
			raw, err := c.Mutate(t.Context(), "replay", "project1", action, "target1")
			if err != nil || !bytes.Contains(raw, []byte(`"replayed":true`)) || posts.Load() != 8 {
				t.Fatalf("reconciliation failed %s: %v", raw, err)
			}
			if _, err := c.FreshLaunch(t.Context(), "stop", "project1", "stop", "target1"); err == nil || posts.Load() != 8 {
				t.Fatal("sent a non-launch action")
			}
		})
	}
}

func TestWorkflowAdmissionIdentity(t *testing.T) {
	for action, good := range workflowAdmissions {
		t.Run(action, func(t *testing.T) {
			valid := func(data string) bool { return validMachineAdmission("project1", action, "target1", []byte(data), nil) }
			if !valid(good) {
				t.Fatal("valid response rejected")
			}
			for _, bad := range []string{
				strings.Replace(good, "project1", "foreign", 1),
				strings.ReplaceAll(good, `"op"`, `"../other"`),
				strings.Replace(good, `"op"`, `null`, 1),
				strings.Replace(good, `{`, `{"deletion":{},`, 1),
			} {
				if valid(bad) {
					t.Fatal("accepted", bad)
				}
			}
			if strings.Contains(good, "target1") && valid(strings.Replace(good, "target1", "wrong", 1)) {
				t.Fatal("wrong target accepted")
			}
			if strings.Count(good, `"op"`) > 1 && valid(strings.Replace(good, `"op"`, `"unrelated"`, 1)) {
				t.Fatal("divergent operation accepted")
			}
			if strings.Contains(good, "original") && valid(strings.ReplaceAll(good, "original", "op")) {
				t.Fatal("historical operation accepted")
			}
		})
	}
}

func TestSnapshotMutationsPreserveRequestAndActionAcrossRestart(t *testing.T) {
	for _, action := range []string{"checkpoint-collect", "checkpoint-cancel", "checkpoint-abort", "checkpoint-suspend-abort", "checkpoint-delete", "suspend", "resume", "snapshot-create", "snapshot-delete", "snapshot-restore", "snapshot-publish", "publication-cancel", "publication-restore", "publication-restore-abort", "publication-delete", "publication-delete-revoke"} {
		t.Run(action, func(t *testing.T) {
			var bodies [][]byte
			expected := "/v1/projects/project1/machines/target1/snapshots"
			if action == "checkpoint-abort" || action == "checkpoint-suspend-abort" || action == "checkpoint-delete" || action == "suspend" || action == "resume" {
				expected = "/v1/projects/project1/machines/target1/" + action
			}
			if action == "checkpoint-collect" {
				expected = "/v1/projects/project1/checkpoints/target1/collect"
			} else if action == "checkpoint-cancel" {
				expected = "/v1/projects/project1/checkpoints/target1/cancel"
			}
			if action == "snapshot-delete" {
				expected = "/v1/projects/project1/snapshots/target1/delete"
			}
			if action == "snapshot-publish" {
				expected = "/v1/projects/project1/snapshots/target1/publications"
			}
			if action == "publication-cancel" {
				expected = "/v1/projects/project1/publications/target1/cancel"
			}
			if action == "publication-restore" {
				expected = "/v1/projects/project1/publications/target1/restore"
			}
			if action == "publication-delete" || action == "publication-delete-revoke" {
				expected = "/v1/projects/project1/publications/target1/" + action[len("publication-"):]
			}
			if action == "publication-restore-abort" {
				expected = "/v1/projects/project1/machines/target1/publication-restore-abort"
			}
			if action == "snapshot-restore" {
				expected = "/v1/projects/project1/snapshots/target1/restore"
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				if r.Method == "GET" {
					w.Write([]byte(`{"can_manage":true}`))
					return
				}
				if r.URL.Path != expected || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
					t.Error("snapshot path or authentication", r.URL.Path)
				}
				body, _ := io.ReadAll(r.Body)
				bodies = append(bodies, body)
				if len(bodies) == 1 {
					http.Error(w, "retry", 503)
					return
				}
				if response, ok := workflowAdmissions[action]; ok {
					io.WriteString(w, response)
					return
				}
				io.WriteString(w, checkpointAdmissionFixture(action))
			}))
			defer server.Close()
			dir := privateDir(t)
			c := openTest(t, server.URL, dir)
			if err := c.Login(context.Background(), "a@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Mutate(context.Background(), "snapshot-a", "project1", action, "target1"); err == nil {
				t.Fatal("lost response accepted")
			}
			c.Close()
			c = openTest(t, server.URL, dir)
			if _, err := c.Mutate(context.Background(), "snapshot-a", "project1", action, "target1"); err != nil {
				t.Fatal(err)
			}
			if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
				t.Fatal("snapshot retry changed request")
			}
			if _, err := c.Mutate(context.Background(), "snapshot-a", "project1", action, "target2"); err == nil {
				t.Fatal("snapshot target reuse accepted")
			}
			if _, err := c.Mutate(context.Background(), "snapshot-a", "project1", "stop", "target1"); err == nil {
				t.Fatal("snapshot request reused for stop")
			}
		})
	}
}

func TestPublicationCollectionReassignBindsTargetNodeAndDisposition(t *testing.T) {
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
		if r.URL.Path != "/v1/projects/project1/publications/target1/collection-reassign" {
			t.Error("reassign path", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, body)
		if len(bodies) == 1 {
			http.Error(w, "retry", 503)
			return
		}
		w.Write([]byte(`{"assignment":{"project_id":"project1","publication_id":"target1","operation_id":"move","tombstone_operation_id":"delete","to_node_id":"node-b","disposition":"source_revoked"},"replayed":false}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if err := c.Login(context.Background(), "a@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReassignPublicationCollection(context.Background(), "move", "project1", "target1", "node-b", "source_lost"); err == nil {
		t.Fatal("unknown disposition accepted")
	}
	if _, err := c.Mutate(context.Background(), "plain", "project1", "publication-collection-reassign", "target1"); err == nil {
		t.Fatal("reassign without target node accepted")
	}
	if _, err := c.ReassignPublicationCollection(context.Background(), "move", "project1", "target1", "node-b", "source_revoked"); err == nil {
		t.Fatal("lost response accepted")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	if _, err := c.ReassignPublicationCollection(context.Background(), "move", "project1", "target1", "node-b", "source_revoked"); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) || !bytes.Contains(bodies[0], []byte(`"to_node_id":"node-b"`)) || !bytes.Contains(bodies[0], []byte(`"disposition":"source_revoked"`)) {
		t.Fatal("reassign retry changed request", string(bodies[0]))
	}
	if _, err := c.ReassignPublicationCollection(context.Background(), "move", "project1", "target1", "node-c", "source_revoked"); err == nil {
		t.Fatal("request name reused for a different target node")
	}
}

func TestPublicationReassignmentRejectsMismatchedReply(t *testing.T) {
	const answer = `{"assignment":{"project_id":"project1","publication_id":"target1","operation_id":"move","tombstone_operation_id":"delete","to_node_id":"node-b","disposition":"source_revoked"}}`
	extra := map[string]string{"to_node_id": "node-b", "disposition": "source_revoked"}
	for _, bad := range []string{
		strings.Replace(answer, "node-b", "node-c", 1),
		strings.Replace(answer, "source_revoked", "source_declared_lost", 1),
		strings.Replace(answer, "delete", "move", 1),
		strings.Replace(answer, "project1", "foreign", 1),
		strings.Replace(answer, "target1", "other", 1),
	} {
		if validMachineAdmission("project1", "publication-collection-reassign", "target1", []byte(bad), extra) {
			t.Fatal("mismatched assignment accepted", bad)
		}
	}
}

func TestPublicationCollectionCachedAssignmentRechecksBothRoles(t *testing.T) {
	const reply = `{"assignment":{"project_id":"project1","publication_id":"target1","operation_id":"move","tombstone_operation_id":"delete","to_node_id":"node-b","disposition":"source_revoked"},"replayed":false}`
	for _, tc := range []struct {
		name, user           string
		manage, admin, allow bool
	}{
		{"writer-demoted-from-platform", "user1", true, false, false},
		{"platform-without-write", "user1", false, true, false},
		{"different-principal", "user2", true, true, false},
		{"platform-writer", "user1", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, sessions, catalogs atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					loginResponse(w)
				case "POST /v1/projects/project1/publications/target1/collection-reassign":
					posts.Add(1)
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, reply)
				case "GET /v1/projects/project1/machine-templates":
					catalogs.Add(1)
					json.NewEncoder(w).Encode(map[string]any{"templates": []any{}, "can_manage": tc.manage})
				case "GET /v1/session":
					sessions.Add(1)
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": tc.user, "platform_admin": tc.admin}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
				default:
					t.Error("unexpected request", r.Method, r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			dir := privateDir(t)
			c := openTest(t, server.URL, dir)
			ctx := context.Background()
			if err := c.Login(ctx, "a@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			move := func() (json.RawMessage, error) {
				return c.ReassignPublicationCollection(ctx, "move", "project1", "target1", "node-b", "source_revoked")
			}
			if _, err := move(); err != nil {
				t.Fatal(err)
			}
			c.Close()
			c = openTest(t, server.URL, dir)
			data, err := move()
			if tc.allow {
				if err != nil || string(data) != reply {
					t.Fatal("authorized replay", err)
				}
			} else if err == nil || len(data) != 0 {
				t.Fatal("cached assignment disclosed")
			}
			if posts.Load() != 1 || catalogs.Load() != 1 || tc.manage && sessions.Load() != 1 {
				t.Fatal("unexpected replay requests", posts.Load(), catalogs.Load(), sessions.Load())
			}
		})
	}
}
