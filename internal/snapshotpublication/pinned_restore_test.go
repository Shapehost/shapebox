package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type countingOutput struct {
	calls int
	data  []byte
}

func (w *countingOutput) WriteAt(p []byte, off int64) (int, error) {
	w.calls++
	return copy(w.data[off:], p), nil
}
func TestPinnedRestoreRejectsWrongManifestBeforeAnyWrite(t *testing.T) {
	e, _, s, r, d, p := publishFixture(t)
	root, data := &countingOutput{data: make([]byte, len(r))}, &countingOutput{data: make([]byte, len(d))}
	if _, err := e.RestorePinnedToScratch(context.Background(), s, publicationID, strings.Repeat("0", 64), root, data); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if root.calls != 0 || data.calls != 0 {
		t.Fatal("untrusted manifest wrote scratch")
	}
	if _, err := e.RestorePinnedToScratch(context.Background(), s, publicationID, p.ManifestSHA256, root, data); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root.data, r) || !bytes.Equal(data.data, d) {
		t.Fatal("wrong reconstructed pair")
	}
}
func TestPinnedRestoreUsesSingleManifestReadAndRejectsCorruptChunk(t *testing.T) {
	for _, mode := range []string{"changed_manifest", "corrupt_chunk", "missing_chunk"} {
		t.Run(mode, func(t *testing.T) {
			e, b, s, r, d, p := publishFixture(t)
			reads := 0
			b.openHook = func(key string) (io.ReadCloser, error) {
				if key == manifestKey(s.ProjectID, publicationID) {
					reads++
					if reads > 1 {
						return io.NopCloser(strings.NewReader("changed")), nil
					}
				}
				if key == chunkKey(s.ProjectID, digest(r)) {
					if mode == "corrupt_chunk" {
						return io.NopCloser(bytes.NewReader([]byte{9, 9, 9})), nil
					}
					if mode == "missing_chunk" {
						return nil, ErrNotFound
					}
				}
				return io.NopCloser(bytes.NewReader(bytes.Clone(b.objects[key]))), nil
			}
			root, data := &countingOutput{data: make([]byte, len(r))}, &countingOutput{data: make([]byte, len(d))}
			_, err := e.RestorePinnedToScratch(context.Background(), s, publicationID, p.ManifestSHA256, root, data)
			if reads != 1 {
				t.Fatal("manifest refetched", reads)
			}
			if mode == "changed_manifest" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || root.calls != 0 || data.calls != 0 {
				t.Fatal("invalid chunk wrote output", err)
			}
		})
	}
}
