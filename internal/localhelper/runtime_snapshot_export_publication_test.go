//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func publicationBytesHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

type publicationWireSource struct {
	runtimeFake
	command    hostruntime.ExportCommand
	root, data []byte
	reads      atomic.Int64
}

func (f *publicationWireSource) BeginSnapshotExport(context.Context, hostruntime.ExportCommand) (hostruntime.ExportStatus, error) {
	return hostruntime.ExportStatus{Version: 1, Command: f.command, CommandSHA256: f.command.SHA256(), State: "prepared"}, nil
}
func (f *publicationWireSource) LookupSnapshotExport(ctx context.Context, c hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
	s, e := f.BeginSnapshotExport(ctx, c)
	return s, true, e
}
func (f *publicationWireSource) ReleaseSnapshotExport(context.Context, hostruntime.ExportCommand, hostruntime.ExportDecision) (hostruntime.ExportStatus, error) {
	return hostruntime.ExportStatus{}, errors.New("unused test mutation")
}
func (f *publicationWireSource) AcquireSnapshotExportChunk(_ context.Context, c hostruntime.ExportCommand, role string, index int64) (*hostruntime.ExportChunk, error) {
	if c.SHA256() != f.command.SHA256() {
		return nil, errors.New("wrong command")
	}
	data := f.root
	if role == "data" {
		data = f.data
	} else if role != "root" {
		return nil, errors.New("wrong role")
	}
	offset := index * snapshotexport.ChunkBytes
	if index < 0 || offset >= int64(len(data)) {
		return nil, errors.New("wrong index")
	}
	end := offset + snapshotexport.ChunkBytes
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	b := append([]byte(nil), data[offset:end]...)
	f.reads.Add(1)
	return &hostruntime.ExportChunk{Bytes: b, SHA256: publicationBytesHash(b)}, nil
}

type publicationWireStore struct {
	objects map[string][]byte
	writes  []string
}

func (s *publicationWireStore) PutIfAbsent(_ context.Context, key string, r io.Reader, size int64) error {
	if _, ok := s.objects[key]; ok {
		return snapshotpublication.ErrConflict
	}
	b, e := io.ReadAll(io.LimitReader(r, size+1))
	if e != nil || int64(len(b)) != size {
		return errors.New("wrong body")
	}
	s.objects[key] = b
	s.writes = append(s.writes, key)
	return nil
}
func (s *publicationWireStore) Open(_ context.Context, key string) (io.ReadCloser, error) {
	b, ok := s.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type publicationScratch []byte

func (b publicationScratch) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > int64(len(b)) {
		return 0, io.ErrShortWrite
	}
	return copy(b[off:], p), nil
}

// This is a software wire contract: a fake sealed source feeds the real Unix
// transport, ReaderAt and publication engine. It is not a managed VM upload.
func TestSnapshotExportUnixReaderPublishesBoundedSparsePair(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-authenticated Unix peer fixture")
	}
	ctx := context.Background()
	g := runtimeObservation()
	root := make([]byte, snapshotexport.ChunkBytes+4096)
	copy(root[len(root)-4096:], bytes.Repeat([]byte{0x51}, 4096))
	data := bytes.Repeat([]byte{0x63}, 1<<20)
	c := hostruntime.ExportCommand{Version: 1, PublicationID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), ProjectID: "project", SnapshotID: strings.Repeat("3", 32), SnapshotManifestSHA256: strings.Repeat("4", 64), NodeID: "node-a", NodeGenerationSHA256: g.SHA256, QualifiedProfileSHA256: g.Generation.ProfileSHA256, BackendID: "local-store", BackendConfigSHA256: strings.Repeat("5", 64), BackendScope: "local", StagingMiB: 40, RemoteMiB: 10}
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: publicationBytesHash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: publicationBytesHash(data)}}
	if !c.Valid() {
		t.Fatal("invalid fixture")
	}
	raw, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	source := &publicationWireSource{command: c, root: root, data: data}
	h := &runtimeHandler{manager: source, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
	socket := fakeUnixHelper(t, h)
	refreshes := 0
	refresh := func(context.Context) (executiongrant.Grant, error) {
		refreshes++
		return signer.SignSnapshotExport(executiongrant.SnapshotExportReadScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC())
	}
	rr, e := NewSnapshotExportReader(ctx, socket, c, "root", refresh)
	if e != nil {
		t.Fatal(e)
	}
	dr, e := NewSnapshotExportReader(ctx, socket, c, "data", refresh)
	if e != nil {
		t.Fatal(e)
	}
	store := &publicationWireStore{objects: map[string][]byte{}}
	engine, e := snapshotpublication.New(store)
	if e != nil {
		t.Fatal(e)
	}
	published, e := engine.Publish(ctx, c.Source, c.PublicationID, rr, dr)
	if e != nil {
		t.Fatal(e)
	}
	if source.reads.Load() != 3 || refreshes != 3 || len(store.objects) != 3 || !strings.HasSuffix(store.writes[len(store.writes)-1], "/manifest-v1.json") {
		t.Fatalf("read/object ordering %d %d %v", source.reads.Load(), refreshes, store.writes)
	}
	restoredRoot := publicationScratch(bytes.Repeat([]byte{0xff}, len(root)))
	restoredData := publicationScratch(bytes.Repeat([]byte{0xff}, len(data)))
	result, e := engine.RestoreToScratch(ctx, c.Source, c.PublicationID, restoredRoot, restoredData)
	if e != nil || result.ManifestSHA256 != published.ManifestSHA256 || !bytes.Equal(root, restoredRoot) || !bytes.Equal(data, restoredData) {
		t.Fatal("wire publication reconstruction", e)
	}
	denied, e := NewSnapshotExportReader(ctx, socket, c, "root", func(context.Context) (executiongrant.Grant, error) {
		return executiongrant.Grant{}, errors.New("authorization revoked")
	})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = denied.ReadAt(make([]byte, snapshotexport.ChunkBytes), 0); e == nil || source.reads.Load() != 3 {
		t.Fatal("revoked read reached source", e, source.reads.Load())
	}
}
