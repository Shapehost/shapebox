package snapshotpublication

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// Interrupt the data upload after storing root. Only copied object bytes,
// source metadata and the verified manifest pin survive into the restore.
func interruptedPublication(t *testing.T, version int) (*memoryBackend, snapshotexport.SourceSpec, string, string) {
	t.Helper()
	ctx := t.Context()
	spec, root, _ := sourceFixture()
	data := bytes.Repeat([]byte("recoverable data disk"), 8192)
	spec.Data = snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}
	b := newMemoryBackend()
	publish := func() (string, error) {
		e, err := New(b)
		if err != nil {
			t.Fatal(err)
		}
		r, d := bytes.NewReader(root), bytes.NewReader(data)
		if version == snapshotexport.Version {
			p, err := e.Publish(ctx, spec, publicationID, r, d)
			return p.ManifestSHA256, err
		}
		p, err := e.PublishV2(ctx, spec, publicationID, snapshotexport.EncoderProfileV2, r, d)
		return p.ManifestSHA256, err
	}
	var dataKey string
	b.fault = func(key string, after bool) error {
		if !after && len(b.puts) == 2 {
			dataKey = key
			return errInjected
		}
		return nil
	}
	manifest := manifestKey(spec.ProjectID, publicationID)
	if pin, err := publish(); !errors.Is(err, errInjected) || pin != "" || len(b.objects) != 1 || b.objects[manifest] != nil || dataKey == manifest {
		t.Fatalf("interrupted publication: pin %q puts %v error %v", pin, b.puts, err)
	}
	b.fault = nil
	pin, err := publish()
	if err != nil || len(b.puts) != 4 || b.puts[2] != dataKey || b.puts[3] != manifest {
		t.Fatalf("retry did not reuse root and publish manifest last: %v %v", b.puts, err)
	}
	e, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.VerifyVersioned(ctx, spec, publicationID, version)
	if err != nil || p.ManifestSHA256 != pin {
		t.Fatalf("verify: %v", err)
	}
	dest := newMemoryBackend()
	for key, raw := range b.objects {
		dest.objects[key] = bytes.Clone(raw)
	}
	clear(root)
	clear(data)
	clear(b.objects)
	return dest, spec, pin, dataKey
}

func TestOfflineRestoreAfterInterruptedPublication(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			b, spec, pin, key := interruptedPublication(t, version)
			good := b.objects[key]
			if len(good) == 0 {
				t.Fatal("missing data fixture")
			}
			for _, mode := range []string{"missing", "corrupt", "repaired"} {
				t.Run(mode, func(t *testing.T) {
					switch mode {
					case "missing":
						delete(b.objects, key)
					case "corrupt":
						b.objects[key] = bytes.Clone(good)
						b.objects[key][len(good)/2] ^= 1
					case "repaired":
						b.objects[key] = good
					}
					e, err := New(b)
					if err != nil {
						t.Fatal(err)
					}
					// Discard both scratch disks between attempts, even a complete root.
					root := memoryOutput(make([]byte, spec.Root.Bytes))
					data := &countingOutput{data: make([]byte, spec.Data.Bytes)}
					p, err := e.RestoreVersionedPinnedToScratch(t.Context(), spec, publicationID, version, pin, root, data)
					if len(b.puts) != 0 || digest(root) != spec.Root.SHA256 {
						t.Fatal("restore wrote backend or failed before root completion", err)
					}
					if mode != "repaired" {
						if err == nil || p != (VersionedPublication{}) || data.calls != 0 {
							t.Fatal("partial pair accepted or unverified data written", p, err)
						}
						want := snapshotexport.ErrIntegrity
						if mode == "missing" {
							want = ErrNotFound
						}
						if !errors.Is(err, want) {
							t.Fatal(err)
						}
						return
					}
					if err != nil || p.ManifestSHA256 != pin || p.ID != publicationID || p.Version != version || digest(data.data) != spec.Data.SHA256 {
						t.Fatal("repaired pair failed", p, err)
					}
				})
			}
		})
	}
}

// A shared cache must not turn a manifest and an incomplete copy into a
// successful restore by borrowing a verified chunk from another backend.
func TestOfflineRestoreRequiresBackendCacheScope(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			first, spec, pin, dataKey := interruptedPublication(t, version)
			second := newMemoryBackend()
			for key, raw := range first.objects {
				if key != dataKey {
					second.objects[key] = bytes.Clone(raw)
				}
			}
			cache, err := snapshotexport.NewChunkCache(2)
			if err != nil {
				t.Fatal(err)
			}
			restore := func(b *memoryBackend, scope string, want error) {
				t.Helper()
				engine, err := New(b)
				if err != nil {
					t.Fatal(err)
				}
				root := &countingOutput{data: make([]byte, spec.Root.Bytes)}
				data := &countingOutput{data: make([]byte, spec.Data.Bytes)}
				opt := snapshotexport.Options{Cache: cache, Scope: scope, ReadAhead: 1}
				p, err := engine.RestoreVersionedPinnedToScratchWith(t.Context(), spec, publicationID, version, pin, root, data, opt)
				if !errors.Is(err, want) || len(b.puts) != 0 {
					t.Errorf("scope %q: got pin %q, err %v, puts %v, want %v", scope, p.ManifestSHA256, err, b.puts, want)
					return
				}
				if want == nil {
					if p.ManifestSHA256 != pin || digest(root.data) != spec.Root.SHA256 || digest(data.data) != spec.Data.SHA256 {
						t.Fatal("wrong pin or disk contents")
					}
				} else if p != (VersionedPublication{}) || data.calls != 0 || (scope == "" && root.calls != 0) {
					t.Fatal("failed restore returned a publication or wrote unverified output")
				}
			}
			restore(first, "", snapshotexport.ErrInvalid)
			restore(second, "", snapshotexport.ErrInvalid)
			restore(first, "first", nil)
			clear(first.objects)
			restore(second, "second", ErrNotFound)
		})
	}
}
