package streamdriver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

// Each reply is internally consistent. Only comparison with the earlier
// admission or preparation can catch the substitution.
func TestFileTransferActionBinding(t *testing.T) {
	for _, tc := range []struct {
		name, action   string
		streams, steps int
		mutate         func(*userclient.FileTransfer)
	}{
		{"renamed upload", "prepare", 0, 0, func(x *userclient.FileTransfer) { x.Input.Name = "other"; x.Command.Name = x.Input.Name }},
		{"other incarnation", "commit", 1, 0, func(x *userclient.FileTransfer) { x.Command.MachineGeneration++ }},
		{"different snapshot", "release", 2, 1, func(x *userclient.FileTransfer) { x.Descriptor.ContentSHA256 = strings.Repeat("a", 64) }},
		{"missing snapshot", "release", 2, 1, func(x *userclient.FileTransfer) { x.Descriptor = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGateway(t)
			releases := 0
			g.mutateTransfer = func(action string, x *userclient.FileTransfer) {
				if action == "release" {
					releases++
				}
				if action != tc.action {
					return
				}
				tc.mutate(x)
				ch, err := x.Command.SHA256()
				if err != nil {
					t.Error(err)
					return
				}
				dh := ""
				if x.Descriptor != nil {
					x.Descriptor.CommandSHA256 = ch
					dh, err = x.Descriptor.SHA256()
					if err != nil || !x.Descriptor.ValidFor(*x.Command) {
						t.Error("invalid fixture descriptor")
						return
					}
				}
				if x.Receipt != nil {
					x.Receipt.CommandSHA256 = ch
					x.Receipt.DescriptorSHA256 = dh
					if !x.Receipt.ValidFor(*x.Command) {
						t.Error("invalid fixture receipt")
					}
				}
			}
			s := spec(File)
			s.MaxTransfers = 2
			r := Run(context.Background(), g.client(t), s)
			g.mu.Lock()
			defer g.mu.Unlock()
			if r.Error != "integrity" || r.IntegrityFailures != 1 || r.Streams != tc.streams || r.Steps != tc.steps || releases != 1 {
				t.Fatalf("result %+v, releases %d", r, releases)
			}
		})
	}
}

func TestFileDownloadRequiresPreparedSnapshot(t *testing.T) {
	g := newFakeGateway(t)
	g.mutateTransfer = func(action string, x *userclient.FileTransfer) {
		if action == "prepare" && x.Input.Action == "get" {
			x.Phase = "allocated"
		}
	}
	r := Run(context.Background(), g.client(t), spec(File))
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Error != "protocol" || r.Streams != 1 || r.Steps != 1 || len(g.released) != 1 {
		t.Fatalf("unprepared download: %+v releases=%d", r, len(g.released))
	}
}

type failedFilePin struct {
	Client
	failAt int
	calls  int
}

func (c *failedFilePin) PinFileTransfer(request, project, machine string, t userclient.FileTransfer) error {
	c.calls++
	if c.calls == c.failAt {
		return os.ErrPermission
	}
	return c.Client.PinFileTransfer(request, project, machine, t)
}

func TestFileLocalPinFailureIsNotCorruption(t *testing.T) {
	for failAt := 1; failAt <= 4; failAt++ {
		g := newFakeGateway(t)
		c := &failedFilePin{Client: g.client(t), failAt: failAt}
		r := Run(t.Context(), c, spec(File))
		if r.Error != "transport" || r.IntegrityFailures != 0 || r.Steps != (failAt-1)/2 || r.Streams != failAt/2 {
			t.Fatalf("pin %d: %+v", failAt, r)
		}
	}
}

// A local replacement fails after the POST. Cleanup requires an exact,
// validated new admission, never an ID from a mismatched reply or replay.
func TestFileAdmissionPersistenceCleanup(t *testing.T) {
	for _, name := range []string{"new", "replay", "unspecified", "changed-input", "duplicate-replay"} {
		t.Run(name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			id := strings.Repeat("a", 32)
			base := "/v1/projects/" + testProject + "/machines/" + testMachine + "/file-transfers"
			var mu sync.Mutex
			var record userclient.FileTransfer
			var releases int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "fixture", Path: "/", HttpOnly: true})
					writeJSON(w, 200, map[string]any{"user": map[string]string{"id": "user"}, "csrf": "fixture", "expires_at": time.Now().Add(time.Hour)})
				case "POST " + base:
					var req struct {
						Key string `json:"key"`
						userclient.FileTransferInput
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Key == "" {
						t.Error("invalid request")
						return
					}
					files, err := filepath.Glob(filepath.Join(dir, "request-stream-*.json"))
					if err != nil || len(files) != 1 {
						t.Error("expected one durable request")
						return
					}
					if err = os.Symlink(files[0], files[0]+".pending"); err != nil {
						t.Error(err)
						return
					}
					record = userclient.FileTransfer{ID: id, Input: req.FileTransferInput, Phase: "pending_discovery"}
					if name == "changed-input" {
						record.Input.Name = "other"
					}
					if name == "duplicate-replay" {
						raw, err := json.Marshal(record)
						if err != nil {
							t.Error(err)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusAccepted)
						w.Write([]byte(`{"replayed":true,"transfer":` + string(raw) + `,"Replayed":false}`))
						return
					}
					reply := map[string]any{"transfer": record}
					if name != "unspecified" {
						reply["replayed"] = name == "replay"
					}
					writeJSON(w, 202, reply)
				case "POST " + base + "/" + id + "/release":
					releases++
					record.Phase = "canceled"
					writeJSON(w, 200, record)
				default:
					t.Error("unexpected request during cleanup")
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err = c.Login(t.Context(), "user@example.test", "test"); err != nil {
				t.Fatal(err)
			}
			r := Run(t.Context(), c, spec(File))
			mu.Lock()
			defer mu.Unlock()
			wantError, wantIntegrity, wantReleases := "transport", 0, 0
			if name == "new" {
				wantReleases = 1
			}
			if name == "changed-input" {
				wantError, wantIntegrity = "integrity", 1
			}
			if r.Error != wantError || r.IntegrityFailures != wantIntegrity || releases != wantReleases || r.Streams != 0 || r.Steps != 0 {
				t.Fatalf("releases %d result %+v", releases, r)
			}
		})
	}
}
