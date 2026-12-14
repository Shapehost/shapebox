package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Interrupt the client immediately after S3 acknowledges the first object.
// The final retry and every restore use the unwrapped production backend.
type interruptPublication struct {
	*Store
	cancel context.CancelFunc
}

func (s interruptPublication) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	err := s.Store.PutIfAbsent(ctx, key, body, size)
	if err == nil {
		s.cancel()
	}
	return err
}

func publishContractPair(t *testing.T, store *Store, list func() []string, dir string, version int) snapshotpublication.ManifestRef {
	t.Helper()
	root := append(make([]byte, snapshotexport.ChunkBytes), []byte("synthetic-root-tail")...)
	data := bytes.Repeat([]byte("synthetic-data"), 8192)
	ref := snapshotpublication.ManifestRef{ID: strings.Repeat("a", 32), Version: version, Source: snapshotexport.SourceSpec{
		ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64),
		Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)},
		Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: hash(data)},
	}}
	source := func(name string, b []byte) *os.File {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		clear(b)
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	r := source("root", root)
	defer r.Close()
	d := source("data", data)
	defer d.Close()
	publish := func(ctx context.Context, backend snapshotpublication.Backend) (string, error) {
		engine, err := snapshotpublication.New(backend)
		if err != nil {
			t.Fatal(err)
		}
		if version == snapshotexport.VersionV2 {
			p, err := engine.PublishV2(ctx, ref.Source, ref.ID, snapshotexport.EncoderProfileV2, r, d)
			return p.ManifestSHA256, err
		}
		p, err := engine.Publish(ctx, ref.Source, ref.ID, r, d)
		return p.ManifestSHA256, err
	}

	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	// A verified chunk must be reused on retry. The next acknowledged PUT
	// should therefore advance from root to data to the complete manifest.
	for n := 1; n <= 3; n++ {
		ctx, cancel := context.WithCancel(t.Context())
		pin, err := publish(ctx, interruptPublication{store, cancel})
		cancel()
		if !errors.Is(err, context.Canceled) || pin != "" {
			t.Fatalf("interrupted publication %d returned pin %q and error %v", n, pin, err)
		}
		keys := list()
		if len(keys) != n {
			t.Fatalf("expected %d objects after interruption, got %v", n, keys)
		}
		if n < 3 {
			for _, key := range keys {
				if !chunkPattern.MatchString(key) {
					t.Fatalf("unexpected object before manifest publication: %s", key)
				}
			}
			if _, err := engine.LookupVersioned(t.Context(), ref.Source, ref.ID, version); !errors.Is(err, snapshotpublication.ErrNotFound) {
				t.Fatalf("incomplete manifest lookup: %v", err)
			}
		}
	}
	// The third PUT succeeded but the caller never received its pin. Check
	// both disks before retry so the retry cannot hide incomplete publication.
	committed, err := engine.VerifyVersioned(t.Context(), ref.Source, ref.ID, version)
	if err != nil {
		t.Fatal(err)
	}
	ref.ManifestSHA256, err = publish(t.Context(), store)
	if err != nil || ref.ManifestSHA256 != committed.ManifestSHA256 {
		t.Fatalf("retry failed to recover the committed manifest pin: %v", err)
	}
	if keys := list(); len(keys) != 3 {
		t.Fatalf("expected two chunks and one manifest after retry, got %v", keys)
	}
	return ref
}

func TestSDKPublicationInterruptedAfterEachObject(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			store, f := newFixture(t)
			list := func() []string {
				f.mu.Lock()
				defer f.mu.Unlock()
				var keys []string
				for path := range f.objects {
					keys = append(keys, strings.TrimPrefix(path, "/snapshot-test/lab/snapshots/"))
				}
				return keys
			}
			publishContractPair(t, store, list, t.TempDir(), version)
			f.mu.Lock()
			defer f.mu.Unlock()
			// Two chunks, the manifest and one conditional manifest replay.
			if f.puts != 4 || len(f.badHeaders) != 0 {
				t.Fatalf("unexpected PUT count or wire contract: %d %v", f.puts, f.badHeaders)
			}
		})
	}
}
