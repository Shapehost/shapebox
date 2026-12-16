package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Both allocations are individually valid. Only the request record ties
// the second one to the runtime observed during the first preparation.
func TestPrepareRejectsReboundUpload(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	input := userclient.FileTransferInput{Action: "put", Name: "sample", Size: 131072, ContentSHA256: hash}
	now := time.Now().UTC()
	cmd := fs.Command{
		Version: 2, TransferID: id, Action: input.Action, Name: input.Name,
		Size: input.Size, ContentSHA256: hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute),
		Runtime: fs.Runtime{
			GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id,
			ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id,
			StartCommandSHA256: hash, NodeID: "node", NodeGenerationSHA256: hash,
			MachineGeneration: 1, AssignmentEpoch: 1,
		},
	}
	path := "/v1/projects/" + id + "/machines/" + id + "/file-transfers"
	replies := make(chan fs.Command, 3)
	replies <- cmd
	other := cmd
	other.MachineGeneration++
	replies <- other
	replies <- cmd
	close(replies)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
			enc.Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
		case path:
			enc.Encode(map[string]any{"transfer": userclient.FileTransfer{ID: id, Input: input, Phase: "pending_discovery"}})
		case path + "/" + id + "/prepare":
			command := <-replies
			digest, err := command.SHA256()
			if err != nil {
				t.Error(err)
				return
			}
			descriptor := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: digest, Size: input.Size, ContentSHA256: hash}
			enc.Encode(userclient.FileTransfer{ID: id, Input: input, Command: &command, Descriptor: &descriptor, Phase: "allocated"})
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	cfg := userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true}
	for i := 0; i < 3; i++ {
		c, err := userclient.Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err = c.Login(ctx, "test@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if _, err = c.CreateFileTransfer(ctx, "retry", id, id, input); err != nil {
				t.Fatal(err)
			}
		}
		got, err := prepareUpload(ctx, c, "retry", id, id, id)
		c.Close()
		if i == 1 {
			if err == nil || got.ID != "" {
				t.Fatal("changed allocation accepted")
			}
		} else if err != nil || got.Command == nil || *got.Command != cmd {
			t.Fatal("original allocation rejected", err)
		}
	}
}
