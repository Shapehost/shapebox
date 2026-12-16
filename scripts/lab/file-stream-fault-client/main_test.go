package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

func TestCommitWritesAuthenticatedRequestWithoutReadingReply(t *testing.T) {
	var b bytes.Buffer
	s := session{Cookie: "private-cookie", CSRF: "private-csrf"}
	if e := sendCommit(&b, "https://127.0.0.1:8443", "/v1/projects/owned/commit", s); e != nil {
		t.Fatal(e)
	}
	r, e := http.ReadRequest(bufio.NewReader(&b))
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(r.Body)
	if r.Method != "POST" || r.URL.Path != "/v1/projects/owned/commit" || string(body) != "{}" || r.Header.Get("X-CSRF-Token") != s.CSRF || r.Header.Get("Origin") != "https://127.0.0.1:8443" {
		t.Fatal("request binding differs")
	}
	c, e := r.Cookie("__Host-shapebox")
	if e != nil || c.Value != s.Cookie {
		t.Fatal("cookie binding differs")
	}
}
func TestProtectedRejectsLinksAndPublicFiles(t *testing.T) {
	base, e := os.MkdirTemp(os.Getenv("HOME"), ".file-fault-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	path := filepath.Join(base, "input")
	if e = os.WriteFile(path, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(path, 32); e != nil {
		t.Skip("trusted private ancestor unavailable")
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(path, 32); e == nil {
		t.Fatal("public accepted")
	}
	os.Chmod(path, 0600)
	if _, e = protected(path, 2); e == nil {
		t.Fatal("oversize accepted")
	}
	link := filepath.Join(base, "alias")
	if e = os.Link(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(path, 32); e == nil {
		t.Fatal("hardlink accepted")
	}
	os.Remove(link)
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(link, 32); e == nil {
		t.Fatal("symlink accepted")
	}
}

func TestAwaitCloseRequiresExactBoundedSignal(t *testing.T) {
	for _, input := range []string{"", "close", "close\r\n", "closed\n", "close \n", "secret-long-unbounded-input"} {
		if e := awaitClose(bytes.NewBufferString(input)); e == nil {
			t.Fatal("malformed close accepted")
		}
	}
	if e := awaitClose(bytes.NewBufferString("close\n")); e != nil {
		t.Fatal(e)
	}
}

// The fault client owns Prepare. The ordinary CLI later reopens this same
// profile and starts with CreateFileTransfer, possibly seeing a completed PUT.
func TestPrepareUploadPinsReplayBeforeStreaming(t *testing.T) {
	for _, scenario := range []string{"same", "changed-generation", "renamed", "already-prepared"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Now().UTC()
			id := strings.Repeat("a", 32)
			request := strings.Repeat("c", 32)
			sum := guestfile.ContentHash([]byte("x"))
			input := userclient.FileTransferInput{Action: "put", Name: "fixture", Size: 1, ContentSHA256: sum}
			record := func(name string, generation int64, phase string) userclient.FileTransfer {
				in := input
				in.Name = name
				command := fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id,
					AssignmentID: id, StartOperationID: id, StartCommandSHA256: sum, NodeID: "node", NodeGenerationSHA256: sum,
					MachineGeneration: generation, AssignmentEpoch: 1}, TransferID: id, Action: "put", Name: name, Size: 1, ContentSHA256: sum, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				ch, err := command.SHA256()
				if err != nil {
					t.Fatal(err)
				}
				d := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: 1, ContentSHA256: sum}
				transfer := userclient.FileTransfer{ID: id, Input: in, Phase: phase, Command: &command, Descriptor: &d}
				if phase == "committed" {
					dh, err := d.SHA256()
					if err != nil {
						t.Fatal(err)
					}
					transfer.Receipt = &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
				}
				return transfer
			}
			stage := record(input.Name, 1, "allocated")
			committed := record(input.Name, 1, "committed")
			switch scenario {
			case "changed-generation":
				committed = record(input.Name, 2, "committed")
			case "renamed":
				stage = record("other", 1, "allocated")
			case "already-prepared":
				stage = record(input.Name, 1, "prepared")
			}
			base := "/v1/projects/" + id + "/machines/" + id + "/file-transfers"
			var mu sync.Mutex
			var key string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
					enc.Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
				case "POST " + base:
					var req struct {
						Key string `json:"key"`
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil || req.Key == "" || (key != "" && key != req.Key) {
						t.Error("wrong request identity")
					}
					reply := userclient.FileTransfer{ID: id, Input: input, Phase: "pending_discovery"}
					if key != "" {
						reply = committed
					}
					w.WriteHeader(http.StatusAccepted)
					enc.Encode(map[string]any{"transfer": reply, "replayed": key != ""})
					key = req.Key
				case "POST " + base + "/" + id + "/prepare":
					enc.Encode(stage)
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
			admitted, err := client.CreateFileTransfer(t.Context(), request, id, id, input)
			if err != nil {
				t.Fatal(err)
			}
			got, err := prepareUpload(t.Context(), client, request, id, id, admitted.ID)
			if scenario == "renamed" || scenario == "already-prepared" {
				if err == nil || got.ID != "" {
					t.Fatal("wrong preparation accepted")
				}
				return
			}
			if err != nil || got.ID != id {
				t.Fatal("preparation", err)
			}
			client.Close()
			reopened, err := userclient.Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			replay, err := reopened.CreateFileTransfer(t.Context(), request, id, id, input)
			if scenario == "changed-generation" {
				if !errors.Is(err, userclient.ErrTransferBinding) || replay.ID != "" {
					t.Fatal("accepted different command after reopen", err)
				}
			} else if err != nil || replay.Receipt == nil || *replay.Receipt != *committed.Receipt {
				t.Fatal("unchanged receipt lost", err)
			}
		})
	}
}
