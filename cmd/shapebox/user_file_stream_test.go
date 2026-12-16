package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

func TestFileCancelAlreadyCommittedPrintsOriginalTerminalReceipt(t *testing.T) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	now := time.Now().UTC()
	command := fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: hash, NodeID: "node", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: id, Action: "put", Name: "sample", Size: 1, ContentSHA256: hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ch, e := command.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	descriptor := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: 1, ContentSHA256: hash}
	dh, _ := descriptor.SHA256()
	receipt := fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
	transfer := userclient.FileTransfer{ID: id, Input: userclient.FileTransferInput{Action: "put", Name: "sample", Size: 1, ContentSHA256: hash}, Command: &command, Descriptor: &descriptor, Receipt: &receipt, Phase: "committed"}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
			return
		}
		if r.URL.Path != "/v1/projects/"+id+"/machines/"+id+"/file-transfers/"+id+"/release" || r.Method != "POST" {
			t.Error("unexpected request")
			w.WriteHeader(404)
			return
		}
		calls++
		json.NewEncoder(w).Encode(transfer)
	}))
	defer server.Close()
	state := filepath.Join(streamTestDir(t), "state")
	c, e := userclient.Open(userclient.Config{Origin: server.URL, DevLoopback: true, StateDirectory: state})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	c.Close()
	var output bytes.Buffer
	e = userFileStreamCommand([]string{"file-cancel", "--origin", server.URL, "--dev-loopback", "--state-dir", state, "--project", id, "--machine", id, "--transfer-id", id}, &output)
	if e != nil {
		t.Fatal(e)
	}
	var got userclient.FileTransfer
	if e = json.Unmarshal(output.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	if calls != 1 || got.Phase != "committed" || got.Receipt == nil || *got.Receipt != receipt {
		t.Fatal("committed receipt altered or falsely released")
	}
}

func TestFileUploadLateCommitDuringReleaseDoesNotReportSuccess(t *testing.T) {
	exercisePreparedUpload(t, "late")
}

func TestFileUploadRecoversLostCommitReply(t *testing.T) {
	exercisePreparedUpload(t, "lost")
}

func TestFileUploadRejectsChangedCommitCommand(t *testing.T) {
	exercisePreparedUpload(t, "changed")
}

func TestFileUploadRejectsChangedReplayAfterLostCommit(t *testing.T) {
	exercisePreparedUpload(t, "lost-changed")
}

func exercisePreparedUpload(t *testing.T, scenario string) {
	t.Helper()
	loseReply := strings.HasPrefix(scenario, "lost")
	id := strings.Repeat("a", 32)
	hash := guestfile.ContentHash([]byte("x"))
	now := time.Now().UTC()
	command := fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: strings.Repeat("b", 64), NodeID: "node", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: id, Action: "put", Name: "sample", Size: 1, ContentSHA256: hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ch, e := command.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	descriptor := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: 1, ContentSHA256: hash}
	dh, _ := descriptor.SHA256()
	prepared := userclient.FileTransfer{ID: id, Input: userclient.FileTransferInput{Action: "put", Name: "sample", Size: 1, ContentSHA256: hash}, Command: &command, Descriptor: &descriptor, Phase: "prepared"}
	prefix := "/v1/projects/" + id + "/machines/" + id + "/file-transfers"
	completed := prepared
	completed.Phase = "committed"
	completed.Receipt = &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
	initial := prepared
	if loseReply {
		// First admission has no command or descriptor. Prepare must persist both.
		initial = userclient.FileTransfer{ID: id, Input: prepared.Input, Phase: "pending_discovery"}
	}
	if scenario == "changed" || scenario == "lost-changed" {
		other := command
		other.MachineGeneration++
		d := descriptor
		d.CommandSHA256, _ = other.SHA256()
		completed.Command, completed.Descriptor = &other, &d
		completed.Receipt.CommandSHA256 = d.CommandSHA256
		completed.Receipt.DescriptorSHA256, _ = d.SHA256()
	}
	var mu sync.Mutex
	var admissions [][]byte
	prepares, commits := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case prefix:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			admissions = append(admissions, body)
			current := initial
			if commits > 0 && loseReply {
				current = completed
			}
			json.NewEncoder(w).Encode(map[string]any{"transfer": current, "replayed": true})
		case prefix + "/" + id + "/prepare":
			prepares++
			json.NewEncoder(w).Encode(prepared)
		case prefix + "/" + id + "/commit":
			commits++
			if loseReply {
				// Commit has taken effect. Drop the connection before sending any response.
				panic(http.ErrAbortHandler)
			}
			late := completed
			if scenario == "late" {
				late.Phase = "releasing"
			}
			json.NewEncoder(w).Encode(late)
		default:
			t.Error("unexpected data replay or endpoint")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	dir := streamTestDir(t)
	input := filepath.Join(dir, "input")
	if e = os.WriteFile(input, []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(dir, "state")
	c, e := userclient.Open(userclient.Config{Origin: server.URL, DevLoopback: true, StateDirectory: state})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	c.Close()
	var output bytes.Buffer
	args := []string{"file-upload", "--origin", server.URL, "--dev-loopback", "--state-dir", state, "--project", id, "--machine", id, "--request", "retry", "--name", "sample", "--input", input}
	e = userFileStreamCommand(args, &output)
	if e == nil || (scenario == "late" && !strings.Contains(e.Error(), "commit not confirmed")) || (scenario == "changed" && !strings.Contains(e.Error(), "binding changed")) {
		t.Fatalf("expected unconfirmed upload, got %v", e)
	}
	var admitted userclient.FileTransfer
	if e = json.Unmarshal(output.Bytes(), &admitted); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(admitted, initial) {
		t.Fatal("lost admitted identity or falsely emitted terminal success")
	}
	if loseReply {
		// Reopen the saved CLI profile with the original input and request name.
		output.Reset()
		err := userFileStreamCommand(args, &output)
		if scenario == "lost-changed" {
			if err == nil || !strings.Contains(err.Error(), "binding changed") || output.Len() != 0 {
				t.Fatal("changed committed command was not refused before output", err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			var replay userclient.FileTransfer
			if err := json.Unmarshal(output.Bytes(), &replay); err != nil || !reflect.DeepEqual(replay, completed) {
				t.Fatal("replay did not return the original committed receipt", err)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if commits != 1 || prepares != 1 {
		t.Fatalf("prepares %d, commits %d", prepares, commits)
	}
	if loseReply && (len(admissions) != 2 || len(admissions[0]) == 0 || !bytes.Equal(admissions[0], admissions[1])) {
		t.Fatal("retry changed the saved request or sent extra admissions")
	}
}

// Each response is valid in isolation, including the recomputed receipt
// digests. Only comparison with the prior response detects substitution.
func TestFileDownloadContinuity(t *testing.T) {
	for _, tc := range []struct {
		name, wantErr string
	}{
		{"fresh", ""},
		{"prepared-replay", ""},
		{"unprepared", "download not prepared"},
		{"changed-name", "binding changed"},
		{"changed-spool", "binding changed"},
		{"missing-release-descriptor", "guest release unconfirmed"},
		{"changed-release-descriptor", "guest release unconfirmed"},
		{"collision", "output must not exist"},
		{"collision-changed-release", "guest staging may remain held"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := strings.Repeat("a", 32)
			now := time.Now().UTC()
			data := []byte("verified")
			in := userclient.FileTransferInput{Action: "get", Name: "sample", MaxBytes: fs.MaxFileBytes}
			cmd := fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: strings.Repeat("b", 64), NodeID: "node", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: id, Action: "get", Name: in.Name, MaxBytes: in.MaxBytes, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			admitted := userclient.FileTransfer{ID: id, Input: in, Phase: "pending_discovery"}
			if tc.name == "changed-name" {
				cmd.Name = "different"
			}
			ch, err := cmd.SHA256()
			if err != nil {
				t.Fatal(err)
			}
			d := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: int64(len(data)), ContentSHA256: guestfile.ContentHash(data)}
			prepared := userclient.FileTransfer{ID: id, Input: in, Phase: "prepared", Command: &cmd, Descriptor: &d}
			prepared.Input.Name = cmd.Name
			other := d
			other.ContentSHA256 = guestfile.ContentHash([]byte("previous"))
			switch tc.name {
			case "prepared-replay":
				admitted = prepared
			case "unprepared":
				prepared.Phase = "ready"
				prepared.Descriptor = nil
			case "changed-spool":
				admitted = prepared
				admitted.Descriptor = &other
			}
			dh, _ := d.SHA256()
			streamed := fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "streamed", CompletedAt: now}
			released := prepared
			released.Phase = "released"
			proof := streamed
			proof.State = "released"
			released.Receipt = &proof
			switch tc.name {
			case "missing-release-descriptor":
				released.Descriptor = nil
				proof.DescriptorSHA256 = ""
			case "changed-release-descriptor", "collision-changed-release":
				released.Descriptor = &other
				proof.DescriptorSHA256, _ = other.SHA256()
			}
			dir := streamTestDir(t)
			path := filepath.Join(dir, "output")
			state := filepath.Join(dir, "state")
			prefix := "/v1/projects/" + id + "/machines/" + id + "/file-transfers"
			var tickets, releases atomic.Int32
			collision := strings.HasPrefix(tc.name, "collision")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				enc := json.NewEncoder(w)
				switch r.URL.Path {
				case "/v1/login":
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
					enc.Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
				case prefix:
					enc.Encode(map[string]any{"transfer": admitted})
				case prefix + "/" + id + "/prepare":
					enc.Encode(prepared)
				case prefix + "/" + id + "/tickets":
					tickets.Add(1)
					enc.Encode(map[string]any{"ticket": "ticket", "expires_at": now.Add(time.Minute)})
				case prefix + "/" + id + "/stream":
					ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"shapebox-file-stream-v2"}})
					if err != nil {
						t.Error(err)
						return
					}
					defer ws.CloseNow()
					if _, _, err = ws.Read(r.Context()); err != nil {
						t.Error(err)
						return
					}
					if collision {
						if err = os.WriteFile(path, []byte("existing"), 0600); err != nil {
							t.Error(err)
							return
						}
					}
					conn := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
					defer conn.Close()
					if err = fs.SendPayload(conn, bytes.NewReader(data), d); err != nil {
						t.Error(err)
						return
					}
					if err = fs.WriteMetadata(conn, fs.Status{Command: cmd, State: "streamed", Descriptor: &d, Receipt: &streamed}); err != nil {
						t.Error(err)
					}
				case prefix + "/" + id + "/release":
					releases.Add(1)
					enc.Encode(released)
				default:
					t.Error("unexpected request")
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			c, err := userclient.Open(userclient.Config{Origin: server.URL, DevLoopback: true, StateDirectory: state})
			if err != nil {
				t.Fatal(err)
			}
			err = c.Login(context.Background(), "test@example.test", "password")
			c.Close()
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = userFileStreamCommand([]string{"file-download", "--origin", server.URL, "--dev-loopback", "--state-dir", state, "--project", id, "--machine", id, "--request", "get", "--name", in.Name, "--output", path, "--timeout", "5s"}, &out)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("want %q, got %v", tc.wantErr, err)
			}
			got, err := os.ReadFile(path)
			if tc.wantErr == "binding changed" || tc.name == "unprepared" {
				if tickets.Load() != 0 || releases.Load() != 0 || !os.IsNotExist(err) {
					t.Fatal("continued after changed preparation")
				}
				return
			}
			want := data
			if collision {
				want = []byte("existing")
			}
			if err != nil || !bytes.Equal(got, want) || tickets.Load() != 1 || releases.Load() != 1 {
				t.Fatal("unexpected output or request count", err)
			}
			if bytes.Contains(out.Bytes(), []byte(`"phase":"released"`)) != (tc.wantErr == "" || tc.name == "collision") {
				t.Fatal("unexpected release confirmation")
			}
		})
	}
}
