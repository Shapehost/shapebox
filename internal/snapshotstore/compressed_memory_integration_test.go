//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Exercise the actual SDK. Faults occur only after a successful response
// from the disposable store, before the engine receives the acknowledgement.
type measurementStore struct {
	*Store
	mode   string
	cancel context.CancelFunc
	puts   int
}

func (s *measurementStore) PutIfAbsent(ctx context.Context, key string, body io.Reader, n int64) error {
	if err := s.Store.PutIfAbsent(ctx, key, body, n); err != nil {
		return err
	}
	s.puts++
	switch s.mode {
	case "ambiguous":
		return errors.New("fixture discarded PUT acknowledgement")
	case "cancel":
		s.cancel()
	}
	return nil
}

func measurePublication(ctx context.Context, store *Store, pattern, mode string, index int) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	backend := &measurementStore{Store: store, mode: mode, cancel: cancel}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		return err
	}
	root := bytes.Repeat([]byte{byte(index + 1)}, int(snapshotexport.ChunkBytes))
	encoding := "gzip"
	if pattern == "incompressible" {
		encoding = "raw"
		if _, err := rand.NewChaCha8([32]byte{byte(index)}).Read(root); err != nil {
			return err
		}
	}
	data := []byte{0}
	id := fmt.Sprintf("%032x", index+1)
	spec := snapshotexport.SourceSpec{ProjectID: fmt.Sprintf("project-%d", index), SnapshotID: id, SourceManifestSHA256: strings.Repeat("2", 64),
		Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)},
		Data: snapshotexport.DiskSpec{Bytes: 1, SHA256: hash(data)}}
	result, err := engine.PublishV2(ctx, spec, id, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
	if mode == "cancel" {
		if !errors.Is(err, context.Canceled) || backend.puts != 1 || result.ManifestSHA256 != "" {
			return fmt.Errorf("cancellation after %d writes: %v", backend.puts, err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if backend.puts != 2 || len(result.Manifest.Root.Extents) != 1 || result.Manifest.Root.Extents[0].Encoding != encoding || result.ManifestSHA256 == "" {
		return fmt.Errorf("unexpected publication after %d writes", backend.puts)
	}
	return nil
}

// Run one case per process and collect peak RSS externally. This includes
// source generation, engine, SDK, readback and cleanup, but no node daemon.
func TestCompressedEngineMemory(t *testing.T) {
	name := os.Getenv("SHAPEBOX_ENGINE_MEMORY_CASE")
	if name == "" {
		t.Skip("opt in with one pattern/mode/workers case")
	}
	fields := strings.Split(name, "/")
	if len(fields) != 3 || (fields[0] != "compressible" && fields[0] != "incompressible") ||
		(fields[1] != "publish" && fields[1] != "cancel" && fields[1] != "ambiguous") ||
		(fields[2] != "1" && fields[2] != "2") || os.Getenv(envTLS) != "" || os.Getenv(envEndpoint) == "" {
		t.Fatal("expected a disposable loopback contract and pattern/mode/workers")
	}
	workers := 1
	if fields[2] == "2" {
		workers = 2
	}
	env := contract(t)
	done := make(chan error, workers)
	start := make(chan struct{})
	for i := range workers {
		go func() { <-start; done <- measurePublication(t.Context(), env.store, fields[0], fields[1], i) }()
	}
	close(start)
	for range workers {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	keys := env.list(t, env.root)
	manifests := 0
	for _, key := range keys {
		if strings.HasSuffix(key, "/manifest-v1.json") {
			manifests++
		}
	}
	want := workers
	if fields[1] == "cancel" {
		want = 0
	}
	if manifests != want || len(keys) != workers+want {
		t.Fatalf("got %d objects, %d manifests", len(keys), manifests)
	}
	t.Logf("case=%s workers=%d objects=%d manifests=%d procs=%d", name, workers, len(keys), manifests, runtime.GOMAXPROCS(0))
}
