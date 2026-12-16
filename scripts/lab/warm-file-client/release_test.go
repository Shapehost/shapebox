package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Model the dedicated issuer profile after a warm resume. A partial PUT
// release has no descriptor, even though its allocation had one.
func TestWarmReleaseChecksProfileBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		replay    bool
		wantPosts int32
		wantOK    bool
	}{
		{"release", false, 1, true},
		{"replay", true, 1, true},
		{"unrecorded", false, 0, false},
		{"no-allocation-pin", false, 0, false},
		{"other-command", false, 0, false},
		{"already-prepared", false, 0, false},
		{"other-upload", false, 0, false},
		{"download", false, 0, false},
		{"live-replay", true, 0, false},
		{"changed-replay-command", true, 0, false},
		{"changed-release-command", false, 1, false},
		{"changed-replay-receipt", true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			id := strings.Repeat("a", 32)
			request := strings.Repeat("c", 32)
			sum := guestfile.ContentHash(bytes.Repeat([]byte{'A'}, declaredBytes))
			if tc.name == "other-upload" {
				sum = guestfile.ContentHash(bytes.Repeat([]byte{'B'}, declaredBytes))
			}
			in := userclient.FileTransferInput{Action: "put", Name: "fixture.bin", Size: declaredBytes, ContentSHA256: sum}
			if tc.name == "download" {
				in = userclient.FileTransferInput{Action: "get", Name: in.Name, MaxBytes: declaredBytes}
			}
			record := func(generation int64, released bool) userclient.FileTransfer {
				cmd := fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id,
					AssignmentID: id, StartOperationID: id, StartCommandSHA256: sum, NodeID: "node", NodeGenerationSHA256: sum,
					MachineGeneration: generation, AssignmentEpoch: 1}, TransferID: id, Action: in.Action, Name: in.Name, Size: in.Size, ContentSHA256: in.ContentSHA256, MaxBytes: in.MaxBytes, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				ch, err := cmd.SHA256()
				if err != nil {
					t.Fatal(err)
				}
				x := userclient.FileTransfer{ID: id, Input: in, Command: &cmd, Phase: "allocated"}
				if released {
					x.Phase = "released"
					x.Receipt = &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, State: "released", CompletedAt: now}
				} else {
					x.Descriptor = &fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: declaredBytes, ContentSHA256: sum}
					if in.Action == "get" {
						x.Phase = "prepared"
					}
				}
				return x
			}
			allocated := record(1, false)
			status := record(1, tc.replay)
			result := record(1, true)
			switch tc.name {
			case "other-command", "changed-replay-command":
				status = record(2, tc.replay)
			case "already-prepared":
				status.Phase = "prepared"
			case "live-replay":
				status = allocated
			case "changed-release-command":
				result = record(2, true)
			case "changed-replay-receipt":
				result.Receipt.CompletedAt = now.Add(time.Second)
			}
			var posts atomic.Int32
			base := "/v1/projects/" + id + "/machines/" + id + "/file-transfers"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
					enc.Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
				case "POST " + base:
					w.WriteHeader(http.StatusAccepted)
					enc.Encode(map[string]any{"transfer": userclient.FileTransfer{ID: id, Input: in, Phase: "pending_discovery"}, "replayed": false})
				case "GET " + base + "/" + id:
					enc.Encode(status)
				case "POST " + base + "/" + id + "/release":
					posts.Add(1)
					enc.Encode(result)
				default:
					t.Error("unexpected request")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			cfg := userclient.Config{Origin: srv.URL, StateDirectory: dir, DevLoopback: true}
			client, err := userclient.Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err = client.Login(t.Context(), "user@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if tc.name != "unrecorded" {
				if _, err = client.CreateFileTransfer(t.Context(), request, id, id, in); err != nil {
					t.Fatal(err)
				}
				if tc.name != "no-allocation-pin" {
					if err = client.PinFileTransfer(request, id, id, allocated); err != nil {
						t.Fatal(err)
					}
				}
			}
			client.Close()
			reopened, err := userclient.Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got, err := terminalRelease(t.Context(), reopened, id, id, id, tc.replay)
			if (err == nil) != tc.wantOK || posts.Load() != tc.wantPosts || (err != nil && got.ID != "") || (err == nil && (got.Receipt == nil || *got.Receipt != *result.Receipt)) {
				t.Fatalf("release requests=%d error=%v", posts.Load(), err)
			}
			if tc.wantOK && reopened.VerifyPinnedFileTransfer(id, id, allocated) != nil {
				t.Fatal("allocation pin lost")
			}
		})
	}
}
