package userclient

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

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
				w.Write([]byte(`{"accepted":true}`))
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
		w.Write([]byte(`{"assignment":{},"replayed":false}`))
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
