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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Each mode reopens the same private profile. Status and release replies can
// change their command or descriptor while remaining internally consistent.
func TestReplayRequiresPreparedIdentityAcrossInvocations(t *testing.T) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("c", 64)
	payload := bytes.Repeat([]byte("A"), fs.MaxChunkBytes+1)
	now := time.Now().UTC()
	input := userclient.FileTransferInput{Action: "get", Name: "fixture", MaxBytes: fs.MaxFileBytes}
	command := fs.Command{Version: fs.Version, Runtime: fs.Runtime{
		GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id,
		ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: hash,
		NodeID: "node", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1,
	}, TransferID: id, Action: "get", Name: input.Name, MaxBytes: input.MaxBytes, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	var fault atomic.Value
	fault.Store("")
	var tickets, releases atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		path := r.URL.Path
		current := command
		if fault.Load() == "command" {
			current.MachineGeneration++
		}
		ch, err := current.SHA256()
		if err != nil {
			t.Error(err)
			return
		}
		d := fs.Descriptor{Version: fs.Version, TransferID: id, CommandSHA256: ch, Size: int64(len(payload)), ContentSHA256: guestfile.ContentHash(payload)}
		if fault.Load() == "descriptor" || fault.Load() == "release" && strings.HasSuffix(path, "/release") {
			d.ContentSHA256 = hash
		}
		dh, _ := d.SHA256()
		record := userclient.FileTransfer{ID: id, Input: input, Phase: "prepared", Command: &current, Descriptor: &d}
		receipt := fs.Receipt{Version: fs.Version, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, CompletedAt: now, State: "streamed"}
		switch {
		case path == "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "fixture", Path: "/", HttpOnly: true})
			enc.Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "fixture", "expires_at": now.Add(time.Hour)})
		case strings.HasSuffix(path, "/file-transfers"):
			enc.Encode(map[string]any{"transfer": userclient.FileTransfer{ID: id, Input: input, Phase: "pending_discovery"}})
		case strings.HasSuffix(path, "/release"):
			releases.Add(1)
			receipt.State = "released"
			record.Phase, record.Receipt = "released", &receipt
			enc.Encode(record)
		case strings.HasSuffix(path, "/tickets"):
			tickets.Add(1)
			enc.Encode(map[string]any{"ticket": "fixture", "expires_at": now.Add(time.Minute)})
		case strings.HasSuffix(path, "/stream"):
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{userclient.FileStreamProtocol}})
			if err != nil {
				t.Error(err)
				return
			}
			defer ws.CloseNow()
			if _, _, err = ws.Read(r.Context()); err != nil {
				t.Error(err)
				return
			}
			conn := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
			defer conn.Close()
			if err = fs.SendPayload(conn, bytes.NewReader(payload), d); err != nil {
				t.Error(err)
				return
			}
			if err = fs.WriteMetadata(conn, fs.Status{Command: current, Descriptor: &d, Receipt: &receipt, State: "streamed"}); err != nil {
				t.Error(err)
			}
		default:
			enc.Encode(record)
		}
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	call := func(mode string) error {
		c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if mode == "prepare" {
			if err = c.Login(ctx, "user@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			return replay(ctx, c, mode, id, id, "original", input.Name, "", io.Discard)
		}
		return replay(ctx, c, mode, id, id, "", "", id, io.Discard)
	}
	if err = call("prepare"); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"command", "descriptor"} {
		fault.Store(change)
		for _, mode := range []string{"partial", "read", "release"} {
			if call(mode) == nil || tickets.Load() != 0 || releases.Load() != 0 {
				t.Fatal("acted on changed status", mode, change)
			}
		}
	}
	fault.Store("")
	if err = call("read"); err != nil || tickets.Load() != 1 {
		t.Fatal("unchanged read", err)
	}
	fault.Store("release")
	if call("release") == nil || releases.Load() != 1 {
		t.Fatal("accepted changed release proof")
	}
	fault.Store("")
	if err = call("release"); err != nil || releases.Load() != 2 {
		t.Fatal("unchanged release", err)
	}
}
