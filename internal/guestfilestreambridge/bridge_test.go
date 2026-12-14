package guestfilestreambridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestfilestream"
)

func command(data []byte) guestfilestream.Command {
	now := time.Now().UTC()
	return guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("7", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat("8", 32), Action: "put", Name: "file.bin", Size: int64(len(data)), ContentSHA256: guestfile.ContentHash(data), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
}

// Exercise ServeConn directly, without a gateway or a guest filesystem.
type parserEngine struct {
	Engine
	calls int
}

func (e *parserEngine) Prepare(_ context.Context, c guestfilestream.Command) (guestfilestream.Descriptor, error) {
	e.calls++
	hash, err := c.SHA256()
	return guestfilestream.Descriptor{Version: c.Version, TransferID: c.TransferID, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}, err
}

func TestGuestBridgeRejectsAmbiguousRequestsBeforeEngine(t *testing.T) {
	c := command([]byte("payload"))
	q := Request{Version: guestfilestream.Version, Operation: "prepare", Command: &c, ExpiresAt: c.ExpiresAt}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	for name, prefix := range map[string]string{
		"duplicate verb":    `"operation":"commit",`,
		"case alias":        `"Operation":"release",`,
		"escaped alias":     `"oper\u0061tion":"lookup",`,
		"duplicate command": `"command":{"action":"get"},`,
		"valid":             "",
	} {
		t.Run(name, func(t *testing.T) {
			engine := &parserEngine{}
			b, err := New(engine, func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil })
			if err != nil {
				t.Fatal(err)
			}
			client, server := net.Pipe()
			defer client.Close()
			done := make(chan struct{})
			go func() { defer close(done); b.ServeConn(context.Background(), server) }()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			body := "{" + prefix + string(raw[1:])
			var frame bytes.Buffer
			binary.Write(&frame, binary.BigEndian, uint32(len(body)))
			frame.WriteString(body)
			if _, err := frame.WriteTo(client); err != nil {
				t.Fatal(err)
			}
			var response Response
			err = guestfilestream.ReadMetadata(client, &response)
			client.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("guest handler did not return")
			}
			if prefix == "" {
				if err != nil || !response.ValidFor(q) || response.Status == nil || response.Status.State != "reserved" || engine.calls != 1 {
					t.Fatalf("valid control failed: %v", err)
				}
			} else if !errors.Is(err, io.EOF) || engine.calls != 0 {
				t.Fatalf("ambiguous request reached guest engine: calls=%d err=%v", engine.calls, err)
			}
		})
	}
}

type interruptedWriter struct {
	Engine
	readErr error
}

func (e *interruptedWriter) Write(_ context.Context, _ guestfilestream.Command, src io.ReadCloser) (guestfilestream.Descriptor, error) {
	defer src.Close()
	_, e.readErr = io.Copy(io.Discard, src)
	return guestfilestream.Descriptor{}, e.readErr
}

// The bridge forwards payload errors to its staging engine through an io.Pipe.
// EOF at the start of a declared body must not make that pipe finish cleanly.
func TestGuestBridgeTruncatedUploadFailsStagingAndReleasesSlot(t *testing.T) {
	c := command([]byte("payload"))
	hash, err := c.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	d := guestfilestream.Descriptor{Version: c.Version, TransferID: c.TransferID, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}
	q := Request{Version: c.Version, Operation: "write", Command: &c, Descriptor: &d, ExpiresAt: c.ExpiresAt}
	engine := &interruptedWriter{}
	b, err := New(engine, func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil })
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() { defer close(done); b.ServeConn(context.Background(), server) }()
	if err := guestfilestream.WriteMetadata(client, q); err != nil {
		t.Fatal(err)
	}
	var response Response
	if err := guestfilestream.ReadMetadata(client, &response); err != nil || !response.ValidFor(q) {
		t.Fatal("write not admitted", err)
	}
	var header [12]byte
	binary.BigEndian.PutUint32(header[8:], uint32(c.Size))
	if _, err := client.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("interrupted upload did not join")
	}
	if !errors.Is(engine.readErr, io.ErrUnexpectedEOF) || b.active != nil {
		t.Fatalf("staging error %v, slot retained %t", engine.readErr, b.active != nil)
	}
}
