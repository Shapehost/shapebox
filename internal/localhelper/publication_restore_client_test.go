package localhelper

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func TestPublicationRestoreWriterRejectsRangeBeforeAuthorityOrIO(t *testing.T) {
	var grants atomic.Int32
	w := &PublicationRestoreWriter{ctx: context.Background(), socket: "/nonexistent/helper", size: snapshotexport.ChunkBytes + 1, refresh: func(context.Context) (executiongrant.Grant, error) {
		grants.Add(1)
		return executiongrant.Grant{}, errors.New("unexpected")
	}}
	for _, in := range []struct {
		off  int64
		size int
	}{{-1, 1}, {1, 1}, {snapshotexport.ChunkBytes + 1, 1}, {0, 1}, {snapshotexport.ChunkBytes, 2}, {0, 0}} {
		if _, err := w.WriteAt(make([]byte, in.size), in.off); err == nil {
			t.Fatal("invalid range accepted")
		}
	}
	if grants.Load() != 0 {
		t.Fatal("invalid ranges fetched authority")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.ctx = ctx
	if _, err := w.WriteAt([]byte{1}, snapshotexport.ChunkBytes); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if n, ack, err := w.WriteAtWithAck([]byte{1}, snapshotexport.ChunkBytes); !errors.Is(err, context.Canceled) || n != 0 || ack != (RuntimePublicationRestoreWriteAck{}) {
		t.Fatal("canceled write returned a receipt", err)
	}
	if grants.Load() != 0 {
		t.Fatal("canceled write fetched authority")
	}
}

func TestPublicationWriteAckMatches(t *testing.T) {
	want := RuntimePublicationRestoreWriteAck{CommandSHA256: "command", Role: "root", Index: 0, Bytes: 4096, SHA256: "chunk"}
	const prefix = `{ "bytes" : 4096, "sha256":"chunk", "role":"root", "command_sha256":"command"`
	const valid = prefix + `, "index":0}`
	if !publicationWriteAckMatches([]byte(valid+"\n"), want) {
		t.Fatal("reordered acknowledgement with explicit index zero rejected")
	}
	for name, raw := range map[string]string{
		"missing":           prefix + `}`,
		"null":              prefix + `,"index":null}`,
		"duplicate":         prefix + `,"index":0,"index":0}`,
		"escaped duplicate": prefix + `,"\u0069ndex":1,"index":0}`,
		"duplicate role":    prefix + `,"role":"root","index":0}`,
		"case":              prefix + `,"Index":0}`,
		"unknown":           prefix + `,"extra":false,"index":0}`,
		"wrong extent":      prefix + `,"index":1}`,
		"quoted":            prefix + `,"index":"0"}`,
		"fraction":          prefix + `,"index":0.0}`,
		"truncated":         prefix + `,"index":0`,
		"trailing value":    valid + `{}`,
		"trailing garbage":  valid + `x`,
	} {
		t.Run(name, func(t *testing.T) {
			if publicationWriteAckMatches([]byte(raw), want) {
				t.Fatal("invalid acknowledgement accepted")
			}
		})
	}
	want.Index = 1
	if !publicationWriteAckMatches([]byte(prefix+`,"index":1}`), want) {
		t.Fatal("nonzero extent rejected")
	}
}
