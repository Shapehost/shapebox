package userclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
)

func TestFileTransferAdmissionRecovery(t *testing.T) {
	record := streamRecord("get", []byte("original"))
	id := record.ID
	pending := FileTransfer{ID: id, Input: record.Input, Phase: "pending_discovery"}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	first := `{"transfer":` + string(raw) + `,"replayed":false}`
	retry := `{"transfer":` + string(raw) + `,"replayed":true}`
	for _, tc := range []struct {
		name, reply         string
		blockWrite, cleanup bool
	}{
		{"duplicate_id", strings.Replace(first, `"id":`, `"id":"other","id":`, 1), false, false},
		{"folded_id", strings.Replace(first, `"id":`, `"ID":"other","id":`, 1), false, false},
		{"nested_input", strings.Replace(first, `"name":`, `"name":"other","name":`, 1), false, false},
		{"duplicate_replayed", strings.Replace(first, `"replayed":`, `"replayed":true,"replayed":`, 1), true, false},
		{"folded_replayed", strings.Replace(first, `"replayed":`, `"REPLAYED":true,"replayed":`, 1), true, false},
		{"legacy", `{"transfer":` + string(raw) + `}`, true, false},
		{"replay", retry, true, false},
		{"fresh", first, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateDir(t)
			const file = "request-stream-recover.json"
			block := filepath.Join(dir, file+".pending")
			requests := make(chan []byte, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				select {
				case requests <- body:
				default:
					t.Error("unexpected extra admission")
					return
				}
				if len(requests) == 1 {
					// The initial request key was already synced. Only the
					// post-admission pin update should fail in these cases.
					if tc.blockWrite {
						if err := os.Symlink(file, block); err != nil {
							t.Error(err)
							return
						}
					}
					io.WriteString(w, tc.reply)
				} else {
					io.WriteString(w, retry)
				}
			}))
			defer server.Close()
			c := openTest(t, server.URL, dir)
			if err := c.Login(t.Context(), "test@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			admit := func() (FileTransfer, error) {
				return c.CreateFileTransfer(t.Context(), "recover", id, id, pending.Input)
			}
			got, err := admit()
			var persistence *TransferPersistenceError
			if err == nil || got != (FileTransfer{}) || errors.As(err, &persistence) != tc.cleanup || tc.cleanup && persistence.TransferID != id {
				t.Fatalf("unexpected admission or cleanup authority: %v", err)
			}
			var saved streamRequestIdentity
			if err := c.store.read(file, &saved); err != nil || saved.TransferID != "" || saved.CommandSHA256 != "" || saved.DescriptorSHA256 != "" || !saved.matches(c, id, id) {
				t.Fatal("invalid reply changed saved identity", err)
			}
			if tc.blockWrite {
				if err := os.Remove(block); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := admit(); err != nil || got != pending {
				t.Fatal("clean replay failed", err)
			}
			if len(requests) != 2 || !bytes.Equal(<-requests, <-requests) {
				t.Fatal("retry changed the request")
			}
		})
	}
}

func TestFileTransferActionWithholdsInvalidTerminalReply(t *testing.T) {
	record := streamRecord("put", []byte("original"))
	record.Phase = "committed"
	digest, err := record.Descriptor.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	record.Receipt = &guestfilestream.Receipt{Version: 2, TransferID: record.ID, CommandSHA256: record.Descriptor.CommandSHA256, DescriptorSHA256: digest, State: record.Phase, CompletedAt: time.Now().UTC()}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for name, reply := range map[string]string{
		"duplicate_phase":      strings.Replace(string(raw), `"phase":`, `"phase":"releasing","phase":`, 1),
		"duplicate_receipt":    strings.Replace(string(raw), `"receipt":`, `"receipt":null,"receipt":`, 1),
		"folded_receipt_state": strings.Replace(string(raw), `"state":`, `"STATE":"released","state":`, 1),
		"wrong_digest":         strings.Replace(string(raw), digest, strings.Repeat("c", 64), 1),
		"wrong_type":           strings.Replace(string(raw), `"phase":"committed"`, `"phase":false`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				io.WriteString(w, reply)
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			if err := c.Login(t.Context(), "test@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if got, err := c.FileTransferAction(t.Context(), record.Command.ProjectID, record.Command.MachineID, record.ID, "commit"); err == nil || got != (FileTransfer{}) {
				t.Fatal("exposed invalid terminal reply", err)
			}
		})
	}
}
