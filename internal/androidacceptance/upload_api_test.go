package androidacceptance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Every record is independently valid, even when the generation or file
// changes. An install proof must still match the original prepared APK.
func TestClientUploadAPKContinuity(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		wantProof                     bool
		admissions, prepares, commits int
	}{
		{"prepared", true, 1, 1, 1},
		{"committed-at-prepare", true, 1, 1, 0},
		{"changed-name", false, 1, 1, 0},
		{"changed-lookup", false, 1, 1, 0},
		{"changed-commit", false, 1, 1, 1},
		{"lost", true, 2, 1, 1},
		{"lost-changed", false, 2, 1, 1},
		{"wrong-local-bytes", false, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			id := strings.Repeat("a", 32)
			apk := []byte("synthetic")
			sum := guestfile.ContentHash(apk)
			in := userclient.FileTransferInput{Action: "put", Name: "sample.apk", Size: int64(len(apk)), ContentSHA256: sum}
			transfer := func(file string, generation int64, committed bool) userclient.FileTransfer {
				input := in
				input.Name = file
				command := fs.Command{Version: 2, Runtime: fs.Runtime{
					GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id,
					AssignmentID: id, StartOperationID: id, StartCommandSHA256: sum, NodeID: "node", NodeGenerationSHA256: sum,
					MachineGeneration: generation, AssignmentEpoch: 1,
				}, TransferID: id, Action: "put", Name: file, Size: in.Size, ContentSHA256: sum, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				ch, err := command.SHA256()
				if err != nil {
					t.Fatal(err)
				}
				d := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: in.Size, ContentSHA256: sum}
				record := userclient.FileTransfer{ID: id, Input: input, Command: &command, Descriptor: &d, Phase: "prepared"}
				if committed {
					dh, err := d.SHA256()
					if err != nil {
						t.Fatal(err)
					}
					record.Phase = "committed"
					record.Receipt = &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
				}
				return record
			}
			prepared := transfer(in.Name, 1, false)
			completed := transfer(in.Name, 1, true)
			admission := userclient.FileTransfer{ID: id, Input: in, Phase: "pending_discovery"}
			switch tc.name {
			case "committed-at-prepare":
				admission, prepared = prepared, completed
			case "changed-lookup":
				admission, prepared = prepared, transfer(in.Name, 2, true)
			case "changed-name":
				prepared = transfer("other.apk", 1, false)
			case "lost-changed", "changed-commit":
				completed = transfer(in.Name, 2, true)
			case "wrong-local-bytes":
				apk = []byte("different")
			}
			lost := strings.HasPrefix(tc.name, "lost")
			base := "/v1/projects/" + id + "/machines/" + id + "/file-transfers"
			var mu sync.Mutex
			var admissions, prepares, commits int
			var key string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "fixture", Path: "/", HttpOnly: true})
					enc.Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "fixture", "expires_at": now.Add(time.Hour)})
				case "POST " + base:
					var req struct {
						Key string `json:"key"`
						userclient.FileTransferInput
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Key == "" || key != "" && key != req.Key || req.FileTransferInput != in {
						t.Error("changed admission request")
					}
					key = req.Key
					admissions++
					current := admission
					if commits > 0 {
						current = completed
					}
					w.WriteHeader(http.StatusAccepted)
					enc.Encode(map[string]any{"transfer": current, "replayed": commits > 0 || admission.Phase == "prepared"})
				case "POST " + base + "/" + id + "/prepare":
					prepares++
					enc.Encode(prepared)
				case "POST " + base + "/" + id + "/commit":
					commits++
					if lost {
						panic(http.ErrAbortHandler)
					}
					enc.Encode(completed)
				default:
					t.Error("unexpected stream or other endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			run := func(login bool) (Upload, error) {
				client, err := userclient.Open(userclient.Config{Origin: srv.URL, StateDirectory: dir, DevLoopback: true})
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if login {
					if err := client.Login(t.Context(), "user@example.test", "test"); err != nil {
						t.Fatal(err)
					}
				}
				return (ClientAPI{C: client, Project: id}).UploadAPK(t.Context(), "retry", id, in.Name, apk, sum)
			}
			got, err := run(true)
			if lost {
				if err == nil || got != (Upload{}) {
					t.Fatal("unconfirmed upload proof")
				}
				got, err = run(false)
			}
			if tc.wantProof {
				if err != nil || got.TransferID != id || !got.Upload.Valid() || got.Upload.Receipt != *completed.Receipt {
					t.Fatal("missing original proof", err)
				}
			} else if err == nil || got != (Upload{}) {
				t.Error("accepted a different APK or command")
			}
			mu.Lock()
			defer mu.Unlock()
			if admissions != tc.admissions || prepares != tc.prepares || commits != tc.commits {
				t.Fatalf("admissions=%d prepares=%d commits=%d", admissions, prepares, commits)
			}
		})
	}
}
