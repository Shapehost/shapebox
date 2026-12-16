package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"io"
	"strings"
	"sync"
	"testing"
)

func v2Fixture(t *testing.T) (*Engine, *memoryBackend, snapshotexport.SourceSpec, []byte, []byte, PublicationV2) {
	t.Helper()
	s, r, d := sourceFixture()
	r = bytes.Repeat([]byte("compressible-data"), 8192)
	s.Root = snapshotexport.DiskSpec{Bytes: int64(len(r)), SHA256: digest(r)}
	b := newMemoryBackend()
	e, _ := New(b)
	p, err := e.PublishV2(context.Background(), s, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(r), bytes.NewReader(d))
	if err != nil {
		t.Fatal(err)
	}
	return e, b, s, r, d, p
}

func TestPublishV2ConcurrentExactReplay(t *testing.T) {
	// Compare against an independent single publish, leaving the shared store empty.
	_, baseline, s, r, d, want := v2Fixture(t)
	b := newMemoryBackend()
	e, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			<-start
			got, err := e.PublishV2(ctx, s, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(r), bytes.NewReader(d))
			if err != nil {
				t.Error(err)
				return
			}
			if got.ManifestSHA256 == "" || got.ManifestSHA256 != want.ManifestSHA256 {
				t.Errorf("manifest digest %q, want %q", got.ManifestSHA256, want.ManifestSHA256)
			}
		})
	}
	close(start)
	wg.Wait()

	// One gzip chunk and one manifest. The zero data disk needs no object.
	if len(b.objects) != 2 || len(baseline.objects) != 2 {
		t.Fatalf("object count after replay %d, baseline %d, want 2 each", len(b.objects), len(baseline.objects))
	}
	for key, raw := range baseline.objects {
		if !bytes.Equal(b.objects[key], raw) {
			t.Fatalf("missing or changed object %q", key)
		}
	}
	root, data := memoryOutput(make([]byte, len(r))), memoryOutput(make([]byte, len(d)))
	_, err = e.RestoreVersionedPinnedToScratch(ctx, s, publicationID, snapshotexport.VersionV2, want.ManifestSHA256, root, data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root, r) || !bytes.Equal(data, d) {
		t.Fatal("pinned restore differs from source after concurrent replay")
	}
}

func TestVersionedV2RoundTripStableLocatorAndV1Compatibility(t *testing.T) {
	e, b, s, r, d, p := v2Fixture(t)
	if p.Manifest.Root.Extents[0].Encoding != "gzip" {
		t.Fatal("fixture not compressed")
	}
	if _, ok := b.objects[manifestKey(s.ProjectID, publicationID)]; !ok {
		t.Fatal("stable locator missing")
	}
	root, data := memoryOutput(make([]byte, len(r))), memoryOutput(make([]byte, len(d)))
	got, err := e.RestoreVersionedPinnedToScratch(context.Background(), s, publicationID, 2, p.ManifestSHA256, root, data)
	if err != nil || got.V2 == nil || got.V1 != nil || !bytes.Equal(root, r) || !bytes.Equal(data, d) {
		t.Fatal(got, err)
	}
	if _, err = e.VerifyVersioned(context.Background(), s, publicationID, 2); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Lookup(context.Background(), s, publicationID); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy reader accepted v2", err)
	}
	before := bytes.Clone(b.objects[manifestKey(s.ProjectID, publicationID)])
	if _, err = e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, ErrConflict) {
		t.Fatal("v1 overwrote v2", err)
	}
	if !bytes.Equal(before, b.objects[manifestKey(s.ProjectID, publicationID)]) {
		t.Fatal("manifest changed")
	}
	old, oldBackend, oldSpec, oldRoot, oldData, oldPub := publishFixture(t)
	oldBytes := bytes.Clone(oldBackend.objects[manifestKey(oldSpec.ProjectID, publicationID)])
	v, err := old.VerifyVersioned(context.Background(), oldSpec, publicationID, 1)
	if err != nil || v.V1 == nil || v.V2 != nil || v.ManifestSHA256 != oldPub.ManifestSHA256 {
		t.Fatal(v, err)
	}
	if _, err = old.PublishV2(context.Background(), oldSpec, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(oldRoot), bytes.NewReader(oldData)); !errors.Is(err, ErrConflict) {
		t.Fatal("v2 overwrote v1", err)
	}
	if !bytes.Equal(oldBytes, oldBackend.objects[manifestKey(oldSpec.ProjectID, publicationID)]) {
		t.Fatal("v1 bytes changed")
	}
}
func TestVersionedPinnedChecksBeforeWritesAndSingleManifestRead(t *testing.T) {
	for _, mode := range []string{"wrong_pin", "wrong_version", "unknown_version", "changed_manifest", "corrupt_chunk", "missing_chunk", "trailing_chunk"} {
		t.Run(mode, func(t *testing.T) {
			e, b, s, r, d, p := v2Fixture(t)
			reads := 0
			b.openHook = func(key string) (io.ReadCloser, error) {
				if key == manifestKey(s.ProjectID, publicationID) {
					reads++
					if reads > 1 {
						return nil, errInjected
					}
				}
				raw, ok := b.objects[key]
				if !ok {
					return nil, ErrNotFound
				}
				if strings.Contains(key, "/chunks/") {
					switch mode {
					case "corrupt_chunk":
						raw = bytes.Repeat([]byte{9}, len(raw))
					case "missing_chunk":
						return nil, ErrNotFound
					case "trailing_chunk":
						raw = append(bytes.Clone(raw), 0)
					}
				}
				return io.NopCloser(bytes.NewReader(raw)), nil
			}
			pin := p.ManifestSHA256
			version := 2
			if mode == "wrong_pin" {
				pin = strings.Repeat("0", 64)
			}
			if mode == "wrong_version" {
				version = 1
			}
			if mode == "unknown_version" {
				version = 3
			}
			root, data := &countingOutput{data: make([]byte, len(r))}, &countingOutput{data: make([]byte, len(d))}
			_, err := e.RestoreVersionedPinnedToScratch(context.Background(), s, publicationID, version, pin, root, data)
			if mode == "changed_manifest" {
				if err != nil || reads != 1 || !bytes.Equal(root.data, r) {
					t.Fatal("manifest refetched", reads, err)
				}
			} else {
				if err == nil {
					t.Fatal("invalid publication restored")
				}
				if root.calls != 0 || data.calls != 0 {
					t.Fatal("unverified bytes written")
				}
			}
			if version == 3 && reads != 0 {
				t.Fatal("unsupported version accessed backend")
			}
		})
	}
}
func TestPublishV2AmbiguousPutAndReadbackCorruption(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		e, b, s, r, d, _ := v2Fixture(t)
		b.objects = map[string][]byte{}
		b.puts = nil
		b.fault = func(key string, after bool) error {
			if after {
				if corrupt && strings.Contains(key, "/chunks/") {
					b.objects[key][0] ^= 1
				}
				return errInjected
			}
			return nil
		}
		_, err := e.PublishV2(context.Background(), s, publicationID, snapshotexport.EncoderProfileV2, bytes.NewReader(r), bytes.NewReader(d))
		if corrupt {
			if err == nil {
				t.Fatal("corrupt readback accepted")
			}
			if _, ok := b.objects[manifestKey(s.ProjectID, publicationID)]; ok {
				t.Fatal("manifest published before chunk verified")
			}
		} else if err != nil {
			t.Fatal("exact readback failed to resolve lost PUT reply", err)
		}
	}
}
func TestPublishV2UnsupportedProfileNoIOAndNoAlternateLocator(t *testing.T) {
	e, b, s, r, d, _ := v2Fixture(t)
	b.puts = nil
	opens := []string{}
	b.openHook = func(key string) (io.ReadCloser, error) { opens = append(opens, key); return nil, ErrNotFound }
	if _, err := e.PublishV2(context.Background(), s, publicationID, "unknown", bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if len(b.puts) != 0 || len(opens) != 0 {
		t.Fatal("invalid profile performed IO")
	}
	if _, err := e.LookupVersioned(context.Background(), s, publicationID, 2); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if len(opens) != 1 || opens[0] != manifestKey(s.ProjectID, publicationID) {
		t.Fatal("alternate lookup", opens)
	}
}

func TestVersionedRestoreRejectsDecodedDigestDespiteValidStoredObject(t *testing.T) {
	e, b, s, r, d, p := v2Fixture(t)
	p.Manifest.Root.Extents[0].SHA256 = strings.Repeat("a", 64)
	raw, err := p.Manifest.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	b.objects[manifestKey(s.ProjectID, publicationID)] = raw
	root, data := &countingOutput{data: make([]byte, len(r))}, &countingOutput{data: make([]byte, len(d))}
	if _, err = e.RestoreVersionedPinnedToScratch(context.Background(), s, publicationID, 2, digest(raw), root, data); err == nil {
		t.Fatal("stored integrity substituted for decoded integrity")
	}
	if root.calls != 0 || data.calls != 0 {
		t.Fatal("decoded corrupt chunk written")
	}
}
