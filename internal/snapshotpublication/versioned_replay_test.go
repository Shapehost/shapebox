package snapshotpublication

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func TestPublishV2ReplayAfterLostPutAndUnavailableReadback(t *testing.T) {
	s, _, _ := sourceFixture()
	root := bytes.Repeat([]byte("compressible-root"), 1024)
	data := []byte{1, 2, 3}
	s.Root = snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}
	s.Data = snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}
	// Recreate the engine on each attempt. Only stored objects survive a restart.
	publish := func(t *testing.T, b *memoryBackend) (PublicationV2, error) {
		t.Helper()
		e, err := New(b)
		if err != nil {
			t.Fatal(err)
		}
		return e.PublishV2(t.Context(), s, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
	}
	baseline := newMemoryBackend()
	want, err := publish(t, baseline)
	if err != nil {
		t.Fatal(err)
	}
	gzip, raw := want.Manifest.Root.Extents[0], want.Manifest.Data.Extents[0]
	if gzip.Encoding != "gzip" || raw.Encoding != "raw" {
		t.Fatal("expected a gzip root and a raw data chunk")
	}
	keys := []string{versionedChunkKey(s.ProjectID, gzip), versionedChunkKey(s.ProjectID, raw), manifestKey(s.ProjectID, publicationID)}
	for i, name := range []string{"gzip", "raw", "manifest"} {
		t.Run(name, func(t *testing.T) {
			b := newMemoryBackend()
			// Lose the PUT reply and the chance to reconcile it by immediate GET.
			b.fault = func(key string, after bool) error {
				if after && key == keys[i] {
					b.openHook = func(string) (io.ReadCloser, error) { return nil, errInjected }
					return errInjected
				}
				return nil
			}
			first, err := publish(t, b)
			if !errors.Is(err, errInjected) || first.ManifestSHA256 != "" {
				t.Fatalf("unresolved PUT returned digest %q, error %v", first.ManifestSHA256, err)
			}
			if !slices.Equal(b.puts, keys[:i+1]) || len(b.objects) != i+1 {
				t.Fatalf("unexpected progress after interruption: %v", b.puts)
			}
			damaged := newMemoryBackend()
			for _, key := range keys[:i+1] {
				if !bytes.Equal(b.objects[key], baseline.objects[key]) {
					t.Fatalf("unexpected stored bytes at %s", key)
				}
				damaged.objects[key] = bytes.Clone(b.objects[key])
			}

			// A damaged last object must block replay without replacement or
			// advancement, including when that object is the manifest itself.
			damaged.objects[keys[i]][0] ^= 1
			before := bytes.Clone(damaged.objects[keys[i]])
			failed, err := publish(t, damaged)
			if err == nil || failed.ManifestSHA256 != "" || len(damaged.objects) != i+1 || !bytes.Equal(damaged.objects[keys[i]], before) {
				t.Fatalf("corrupt replay returned digest %q, error %v, PUTs %v", failed.ManifestSHA256, err, damaged.puts)
			}

			// On the intact prefix, lose every remaining PUT reply but allow
			// readback. Verified chunks must be reused, even after a manifest PUT.
			b.openHook = nil
			b.puts = nil
			b.fault = func(_ string, after bool) error {
				if after {
					return errInjected
				}
				return nil
			}
			got, err := publish(t, b)
			if err != nil || got.ManifestSHA256 != want.ManifestSHA256 {
				t.Fatalf("replay returned digest %q, want %q, error %v", got.ManifestSHA256, want.ManifestSHA256, err)
			}
			if !slices.Equal(b.puts, keys[min(i+1, len(keys)-1):]) || len(b.objects) != len(keys) {
				t.Fatalf("unexpected replay PUTs %v", b.puts)
			}
			for _, key := range keys {
				if !bytes.Equal(b.objects[key], baseline.objects[key]) {
					t.Fatalf("replay changed %s", key)
				}
			}
		})
	}
}
