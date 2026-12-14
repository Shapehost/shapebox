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
	"testing"
	"time"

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
	exercisePreparedUpload(t, false)
}

func TestFileUploadRecoversLostCommitReply(t *testing.T) {
	exercisePreparedUpload(t, true)
}

func exercisePreparedUpload(t *testing.T, loseReply bool) {
	t.Helper()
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
			current := prepared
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
			late.Phase = "releasing"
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
	if e == nil || (!loseReply && !strings.Contains(e.Error(), "commit not confirmed")) {
		t.Fatalf("expected unconfirmed upload, got %v", e)
	}
	var admitted userclient.FileTransfer
	if e = json.Unmarshal(output.Bytes(), &admitted); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(admitted, prepared) {
		t.Fatal("lost admitted identity or falsely emitted terminal success")
	}
	if loseReply {
		// Reopen the saved CLI profile with the original input and request name.
		output.Reset()
		if err := userFileStreamCommand(args, &output); err != nil {
			t.Fatal(err)
		}
		var replay userclient.FileTransfer
		if err := json.Unmarshal(output.Bytes(), &replay); err != nil || !reflect.DeepEqual(replay, completed) {
			t.Fatal("replay did not return the original committed receipt", err)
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
