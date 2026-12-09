package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfile"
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
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true})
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
	commits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": id}, "csrf": "csrf", "expires_at": now.Add(time.Hour)})
			return
		}
		switch r.URL.Path {
		case prefix:
			json.NewEncoder(w).Encode(map[string]any{"transfer": prepared, "replayed": true})
		case prefix + "/" + id + "/prepare":
			json.NewEncoder(w).Encode(prepared)
		case prefix + "/" + id + "/commit":
			commits++
			late := prepared
			late.Phase = "releasing"
			late.Receipt = &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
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
	e = userFileStreamCommand([]string{"file-upload", "--origin", server.URL, "--dev-loopback", "--state-dir", state, "--project", id, "--machine", id, "--request", "retry", "--name", "sample", "--input", input}, &output)
	if e == nil || !strings.Contains(e.Error(), "commit not confirmed") {
		t.Fatalf("pending cancel reported success: %v", e)
	}
	var admitted userclient.FileTransfer
	if e = json.Unmarshal(output.Bytes(), &admitted); e != nil {
		t.Fatal(e)
	}
	if admitted.ID != id || commits != 1 || admitted.Phase != "prepared" {
		t.Fatal("lost admitted identity or falsely emitted terminal success")
	}
}
