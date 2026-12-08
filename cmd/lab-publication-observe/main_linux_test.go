//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func fixture() (record, publicationconfig.Destination, machines.PublicationBackend) {
	d := publicationconfig.Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "publication-worker/service-split-123456abcdef", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	identity, _ := d.Identity()
	source := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: strings.Repeat("b", 64), Root: snapshotexport.DiskSpec{Bytes: 3, SHA256: digest([]byte("abc"))}, Data: snapshotexport.DiskSpec{Bytes: 3, SHA256: digest([]byte("def"))}}
	p := machines.SnapshotPublication{ID: strings.Repeat("c", 32), OperationID: strings.Repeat("d", 32), State: "pending", Backend: identity, ProjectID: source.ProjectID, SnapshotID: source.SnapshotID, SourceManifestSHA256: source.SourceManifestSHA256, Source: source}
	return record{Publication: p, Chunk: chunk{Role: "root", Bytes: 3, SHA256: source.Root.SHA256}}, d, identity
}

type backend struct {
	objects       map[string][]byte
	puts          int
	manifestReads int
	late          bool
}

func (b *backend) PutIfAbsent(_ context.Context, key string, r io.Reader, n int64) error {
	b.puts++
	raw, _ := io.ReadAll(r)
	b.objects[key] = raw
	return nil
}
func (b *backend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.HasSuffix(key, "manifest-v1.json") {
		b.manifestReads++
		if b.late && b.manifestReads == 1 {
			return nil, snapshotpublication.ErrNotFound
		}
	}
	raw, ok := b.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}
func TestValidateBoundLabRecord(t *testing.T) {
	r, d, id := fixture()
	if err := validate(r, d, id); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*record){func(r *record) { r.Publication.State = "released" }, func(r *record) { r.Publication.Backend.ConfigSHA256 = strings.Repeat("0", 64) }, func(r *record) { r.Publication.SnapshotID = strings.Repeat("f", 32) }, func(r *record) { r.Chunk.Index = 1 }, func(r *record) { r.Chunk.Bytes = 4 }, func(r *record) { r.Chunk.SHA256 = "../bad" }} {
		changed := r
		change(&changed)
		if validate(changed, d, id) == nil {
			t.Fatal("invalid record accepted")
		}
	}
	d.Prefix = "other"
	if validate(r, d, id) == nil {
		t.Fatal("unscoped namespace accepted")
	}
}
func TestExactChunkAndMissedBoundary(t *testing.T) {
	r, _, _ := fixture()
	key := "projects/" + r.Publication.ProjectID + "/chunks/raw/" + r.Chunk.SHA256
	b := &backend{objects: map[string][]byte{}}
	if found, err := checkChunk(context.Background(), b, r); found || err != nil {
		t.Fatal(found, err)
	}
	for _, raw := range [][]byte{[]byte("ab"), []byte("abcd"), []byte("bad")} {
		b.objects[key] = raw
		if found, err := checkChunk(context.Background(), b, r); found || err == nil {
			t.Fatal("bad bytes accepted")
		}
	}
	b.objects[key] = []byte("abc")
	if found, err := checkChunk(context.Background(), b, r); !found || err != nil {
		t.Fatal(found, err)
	}
	if b.puts != 0 {
		t.Fatal("observer wrote objects")
	}
	engine, _ := snapshotpublication.New(b)
	if _, err := engine.Publish(context.Background(), r.Publication.Source, r.Publication.ID, bytes.NewReader([]byte("abc")), bytes.NewReader([]byte("def"))); err != nil {
		t.Fatal(err)
	}
	for _, late := range []bool{false, true} {
		b.late = late
		b.manifestReads = 0
		if found, err := checkChunk(context.Background(), b, r); found || err == nil {
			t.Fatal("completed manifest boundary accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := observe(ctx, b, r); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
