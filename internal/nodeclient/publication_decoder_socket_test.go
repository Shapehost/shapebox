package nodeclient_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/localhelper"
)

// decoderSocket checks the writer's actual frames against the mixed fixture.
// This is a private test peer, not the installed helper or a grant verifier.
func decoderSocket(t *testing.T, omitIndex bool) (string, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "decoder-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	socket := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	roles := []string{"root", "data"}
	if omitIndex {
		roles = roles[:1]
	}
	var mu sync.Mutex
	var command string
	count := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		reject := func(reason string) {
			t.Error(reason)
			http.Error(w, "invalid decoder write", http.StatusBadRequest)
		}
		if count >= len(roles) || r.Method != http.MethodPost || r.RequestURI != "/v1/linux-runtime/publication-restore/write" ||
			r.Header.Get("Content-Type") != "application/octet-stream" || len(r.TransferEncoding) != 0 ||
			r.ContentLength < 5 || r.ContentLength > 4+65536+4096 {
			reject("unexpected decoder write request")
			return
		}
		frame, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
		if err != nil || int64(len(frame)) != r.ContentLength {
			reject("incomplete decoder write")
			return
		}
		size := binary.BigEndian.Uint32(frame[:4])
		if size == 0 || size > 65536 || int(size)+4 >= len(frame) {
			reject("invalid decoder metadata length")
			return
		}
		meta, payload := frame[4:4+size], frame[4+size:]
		var in localhelper.RuntimePublicationRestoreWriteRequest
		if err := json.Unmarshal(meta, &in); err != nil {
			reject("invalid decoder metadata")
			return
		}
		// Check the writer's exact encoding, including an explicit zero index.
		wire, err := json.Marshal(in)
		if err != nil || !bytes.Equal(wire, meta) || in.Role != roles[count] || in.Index != 0 || in.Bytes != int64(len(payload)) {
			reject("unexpected decoder extent")
			return
		}
		spec, err := in.Command.PublicationRestoreSpec()
		if err != nil || spec.Source.EffectiveManifestVersion() != 2 || (count > 0 && command != in.Command.SHA256()) {
			reject("unexpected decoder command")
			return
		}
		command = in.Command.SHA256()
		disk, length := spec.Source.Snapshot.Root, 4096
		if in.Role == "data" {
			disk, length = spec.Source.Snapshot.Data, 4
		}
		sum := sha256.Sum256(payload)
		digest := hex.EncodeToString(sum[:])
		if len(payload) != length || disk.Bytes != in.Bytes || disk.SHA256 != digest || in.SHA256 != digest {
			reject("decoder payload differs from snapshot")
			return
		}
		ack := map[string]any{"command_sha256": command, "role": in.Role, "bytes": len(payload), "sha256": digest}
		if !omitIndex {
			ack["index"] = in.Index
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(ack); err != nil {
			t.Error(err)
			return
		}
		count++
	})
	server := &http.Server{Handler: handler, MaxHeaderBytes: 4096, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			server.Close()
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("decoder socket stopped unexpectedly: %v", err)
		}
	})
	return socket, func() {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if count != len(roles) {
			t.Fatalf("decoder writes = %d, want %d", count, len(roles))
		}
	}
}
