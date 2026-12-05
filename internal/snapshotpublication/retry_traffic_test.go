package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

// trafficBackend counts the chunk bodies the engine uploads and the bytes it
// reads back, the two costs a retried publication repeats (SNP-57).
type trafficBackend struct {
	*memoryBackend
	mu                    sync.Mutex
	chunkPuts             int
	chunkUpload, readback int64
}

func (b *trafficBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	if strings.Contains(key, "/chunks/") {
		b.mu.Lock()
		b.chunkPuts++
		b.chunkUpload += size
		b.mu.Unlock()
	}
	return b.memoryBackend.PutIfAbsent(ctx, key, body, size)
}
func (b *trafficBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	stream, err := b.memoryBackend.Open(ctx, key)
	if err != nil || stream == nil {
		return stream, err
	}
	return &countedStream{ReadCloser: stream, backend: b}, nil
}
func (b *trafficBackend) reset() (puts int, upload, read int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	puts, upload, read = b.chunkPuts, b.chunkUpload, b.readback
	b.chunkPuts, b.chunkUpload, b.readback = 0, 0, 0
	return
}

type countedStream struct {
	io.ReadCloser
	backend *trafficBackend
}

func (s *countedStream) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	s.backend.mu.Lock()
	s.backend.readback += int64(n)
	s.backend.mu.Unlock()
	return n, err
}

// retryFixture is a source of three stored-size chunks (two full 8 MiB root
// chunks, a short root tail and a data chunk) whose manifest PUT is refused,
// so every pass fails only after all chunks are stored.
func retryFixture(t *testing.T) (*trafficBackend, *Engine, snapshotexport.SourceSpec, []byte, []byte, *bool) {
	t.Helper()
	random := rand.New(rand.NewPCG(57, 57))
	root := make([]byte, 2*snapshotexport.ChunkBytes+4096)
	data := make([]byte, 8192)
	for _, b := range [][]byte{root, data} {
		for i := range b {
			b[i] = byte(random.Uint32())
		}
	}
	s := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
	refuse := true
	b := &trafficBackend{memoryBackend: newMemoryBackend()}
	b.fault = func(key string, after bool) error {
		if refuse && !after && strings.Contains(key, "/publications/") {
			return errInjected
		}
		return nil
	}
	e, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	return b, e, s, root, data, &refuse
}

// SNP-57: a publication refused after N stored chunks must not upload those
// chunks' bodies again on each retry. Each retry still reads every stored
// chunk back in full (the integrity check that allows the skip).
func TestRetriedPublicationSkipsUploadOfVerifiedStoredChunks(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			b, e, s, root, data, refuse := retryFixture(t)
			publish := func() error {
				if version == "v1" {
					_, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(root), bytes.NewReader(data))
					return err
				}
				_, err := e.PublishV2(context.Background(), s, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
				return err
			}
			if err := publish(); !errors.Is(err, errInjected) {
				t.Fatal("first pass", err)
			}
			puts, upload, _ := b.reset()
			stored := int64(0)
			for k, v := range b.objects {
				if strings.Contains(k, "/chunks/") {
					stored += int64(len(v))
				}
			}
			if puts != 4 || upload != stored {
				t.Fatalf("first pass uploaded %d chunks, %d bytes; want 4 chunks, %d bytes", puts, upload, stored)
			}
			for pass := 2; pass <= 3; pass++ {
				if err := publish(); !errors.Is(err, errInjected) {
					t.Fatal("retry pass", pass, err)
				}
				puts, upload, read := b.reset()
				t.Logf("SNP57 %s retry pass %d after 4 stored chunks: chunk PUTs=%d uploaded=%d B read back=%d B", version, pass, puts, upload, read)
				if puts != 0 || upload != 0 {
					t.Fatalf("retry pass %d re-uploaded %d stored chunks (%d bytes)", pass, puts, upload)
				}
				if read != stored {
					t.Fatalf("retry pass %d read back %d bytes; want every stored chunk once (%d)", pass, read, stored)
				}
				if _, ok := b.objects[manifestKey(s.ProjectID, publicationID)]; ok {
					t.Fatal("refused manifest stored")
				}
			}
			*refuse = false
			if err := publish(); err != nil {
				t.Fatal("publication after the refusal cleared", err)
			}
			if puts, _, _ := b.reset(); puts != 0 {
				t.Fatal("completing pass re-uploaded stored chunks", puts)
			}
			manifestVersion := snapshotexport.Version
			if version == "v2" {
				manifestVersion = snapshotexport.VersionV2
			}
			if _, err := e.VerifyVersioned(context.Background(), s, publicationID, manifestVersion); err != nil {
				t.Fatal("verify after completion", err)
			}
		})
	}
}

// A stored object that does not read back exactly is never skipped: the PUT
// is still attempted (it cannot overwrite) and the readback refuses it.
func TestStoredChunkSkippedOnlyOnExactReadback(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		for _, name := range []string{"corrupt", "short", "unreadable", "nil-stream"} {
			t.Run(version+"/"+name, func(t *testing.T) {
				b, e, s, root, data, refuse := retryFixture(t)
				*refuse = false // only the chunk can fail this publication
				// Random bytes do not compress, so v2 stores this chunk raw at
				// the same content-addressed key as v1.
				key := chunkKey(s.ProjectID, digest(root[:snapshotexport.ChunkBytes]))
				stored := bytes.Clone(root[:snapshotexport.ChunkBytes])
				switch name {
				case "corrupt":
					stored[100] ^= 1
				case "short":
					stored = stored[:len(stored)-1]
				}
				b.objects[key] = stored
				if name == "unreadable" || name == "nil-stream" {
					b.openHook = func(k string) (io.ReadCloser, error) {
						if k == key && name == "unreadable" {
							return nil, errInjected
						}
						if k == key {
							return nil, nil // a broken backend: no error, no stream
						}
						raw, ok := b.objects[k]
						if !ok {
							return nil, ErrNotFound
						}
						return io.NopCloser(bytes.NewReader(bytes.Clone(raw))), nil
					}
				}
				var err error
				if version == "v1" {
					_, err = e.Publish(context.Background(), s, publicationID, bytes.NewReader(root), bytes.NewReader(data))
				} else {
					_, err = e.PublishV2(context.Background(), s, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
				}
				if err == nil {
					t.Fatal("publication accepted a stored chunk that does not read back exactly")
				}
				if b.chunkPuts == 0 || b.memoryBackend.puts[0] != key {
					t.Fatal("chunk that failed readback was skipped without an upload attempt", b.memoryBackend.puts)
				}
				if !bytes.Equal(b.objects[key], stored) {
					t.Fatal("stored object overwritten")
				}
				if _, ok := b.objects[manifestKey(s.ProjectID, publicationID)]; ok {
					t.Fatal("manifest published over a chunk that does not read back exactly")
				}
			})
		}
	}
}
