package guestfilestreambridge

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
)

// Drive the guest parser and disk journal directly. Even when all the
// expected bytes reach staging, only a verified final frame permits commit.
func TestFileStreamBridgeMalformedUploadActualEngine(t *testing.T) {
	for _, name := range []string{"wrong_digest", "wrong_final_offset", "missing_final_frame"} {
		t.Run(name, func(t *testing.T) {
			b, _ := testBridge(t)
			data := bytes.Repeat([]byte("x"), guestfilestream.MaxChunkBytes+1)
			c := command(data)
			q := Request{Version: c.Version, Operation: "prepare", Command: &c, ExpiresAt: c.ExpiresAt}
			reserved := control(t, b, q).Status
			if reserved == nil || reserved.State != "reserved" || reserved.Descriptor == nil {
				t.Fatal("expected a put reservation")
			}
			d := *reserved.Descriptor
			var wire bytes.Buffer
			if err := guestfilestream.SendPayload(&wire, bytes.NewReader(data), d); err != nil {
				t.Fatal(err)
			}
			raw := wire.Bytes()
			final := len(raw) - 12 // terminal frame: uint64 offset, uint32 length
			switch name {
			case "wrong_digest":
				raw[final-1] ^= 1
			case "wrong_final_offset":
				raw[final+7] ^= 1
			case "missing_final_frame":
				raw = raw[:final]
			}
			q.Operation, q.Descriptor = "write", &d
			client, _, done := exchange(t, b, q)
			defer client.Close()
			if _, err := client.Write(raw); err != nil {
				t.Fatal("upload did not reach the guest", err)
			}
			if name == "missing_final_frame" {
				client.Close()
			} else {
				var reply [1]byte
				if n, err := client.Read(reply[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatal("expected disconnect without a write acknowledgement", n, err)
				}
			}
			select {
			case <-done:
			case <-time.After(watchdog):
				t.Fatal("write handler did not join")
			}
			if b.active != nil {
				t.Fatal("retained stream slot")
			}
			q.Operation, q.Descriptor = "lookup", nil
			state := control(t, b, q).Status
			if state == nil || state.State != "allocated" || state.Receipt != nil || state.Descriptor != nil {
				t.Fatal("expected only an allocated staging file", state)
			}
			if _, err := b.engine.Commit(t.Context(), c, d); !errors.Is(err, guestfilestream.ErrUncertain) {
				t.Fatal("commit did not refuse the incomplete transfer", err)
			}
			q.Operation = "release"
			if released := control(t, b, q).Status; released == nil || released.State != "released" {
				t.Fatal("could not release incomplete staging", released)
			}

			// A fresh transfer to the same name must still be able to publish.
			c.TransferID = strings.Repeat("9", 32)
			q.Operation = "prepare"
			fresh := control(t, b, q).Status
			if fresh == nil || fresh.State != "reserved" || fresh.Descriptor == nil {
				t.Fatal("expected a fresh reservation")
			}
			q.Operation, q.Descriptor = "write", fresh.Descriptor
			retry, _, joined := exchange(t, b, q)
			defer retry.Close()
			if err := guestfilestream.SendPayload(retry, bytes.NewReader(data), *q.Descriptor); err != nil {
				t.Fatal(err)
			}
			var status guestfilestream.Status
			if err := guestfilestream.ReadMetadata(retry, &status); err != nil || !status.ValidFor(c) || status.State != "prepared" {
				t.Fatal("fresh upload failed", err)
			}
			retry.Close()
			select {
			case <-joined:
			case <-time.After(watchdog):
				t.Fatal("fresh write did not join")
			}
			q.Operation = "commit"
			if committed := control(t, b, q).Status; committed == nil || committed.State != "committed" {
				t.Fatal("fresh upload did not publish", committed)
			}
		})
	}
}
