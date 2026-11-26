package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

// versionedFixture is a versioned S3 bucket fake (SEC-04). The client under
// test talks to it over HTTP like any provider; the tests then act as a second
// bucket writer holding the same credential, which can overwrite any key (no
// If-None-Match), delete it, or roll it back by deleting its newest version.
// A nil version is a delete marker.
type versionedFixture struct {
	mu       sync.Mutex
	versions map[string][][]byte
	deletes  int
}

const versionedRoot = "/snapshot-test/lab/snapshots/"

func (f *versionedFixture) current(path string) ([]byte, bool) {
	v := f.versions[path]
	if len(v) == 0 || v[len(v)-1] == nil {
		return nil, false
	}
	return v[len(v)-1], true
}
func (f *versionedFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case "PUT":
		raw, e := io.ReadAll(io.LimitReader(r.Body, snapshotexport.ChunkBytes+1))
		if e != nil {
			errorXML(w, 500, "InternalError")
			return
		}
		if _, exists := f.current(r.URL.Path); exists && r.Header.Get("If-None-Match") == "*" {
			errorXML(w, 412, "PreconditionFailed")
			return
		}
		f.versions[r.URL.Path] = append(f.versions[r.URL.Path], raw)
		w.WriteHeader(200)
	case "GET":
		raw, ok := f.current(r.URL.Path)
		if !ok {
			errorXML(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		w.Write(raw)
	case "DELETE":
		f.deletes++
		f.versions[r.URL.Path] = append(f.versions[r.URL.Path], nil)
		w.WriteHeader(204)
	default:
		errorXML(w, 405, "MethodNotAllowed")
	}
}

// overwrite writes a new current version the way a second writer would.
func (f *versionedFixture) overwrite(key string, raw []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.versions[versionedRoot+key] = append(f.versions[versionedRoot+key], bytes.Clone(raw))
}

// beneath inserts an older version under the current one.
func (f *versionedFixture) beneath(key string, raw []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.versions[versionedRoot+key]
	f.versions[versionedRoot+key] = append([][]byte{bytes.Clone(raw)}, v...)
}

// rollback deletes the newest version (DeleteObject with its VersionId),
// exposing the previous one. Rolling back a delete marker undeletes.
func (f *versionedFixture) rollback(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.versions[versionedRoot+key]
	f.versions[versionedRoot+key] = v[:len(v)-1]
}
func (f *versionedFixture) read(key string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := f.current(versionedRoot + key)
	return bytes.Clone(raw)
}

// countingScratch records every write so a refusal can be shown to precede
// any output.
type countingScratch struct {
	data   []byte
	writes int
}

func (s *countingScratch) WriteAt(p []byte, offset int64) (int, error) {
	s.writes++
	return scratch(s.data).WriteAt(p, offset)
}

type bucketWriterCase struct {
	f          *versionedFixture
	store      *Store
	engine     *snapshotpublication.Engine
	spec       snapshotexport.SourceSpec
	root, data []byte
	// id is a v1 publication pinned at pin; alt is a v2 publication of the
	// SAME source, so its manifest is canonical and source-bound for id too.
	id, alt  string
	pin      string
	altPin   string
	chunkKey string
}

func newBucketWriterCase(t *testing.T) bucketWriterCase {
	t.Helper()
	f := &versionedFixture{versions: map[string][][]byte{}}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	store, err := New(config(server.URL), credentials())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	root := append(bytes.Repeat([]byte("root-"), int(snapshotexport.ChunkBytes/5+1))[:snapshotexport.ChunkBytes], []byte("captured-root-tail")...)
	data := []byte("captured-data")
	spec := snapshotexport.SourceSpec{ProjectID: "project-a", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: strings.Repeat("b", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: hash(data)}}
	c := bucketWriterCase{f: f, store: store, engine: engine, spec: spec, root: root, data: data, id: strings.Repeat("c", 32), alt: strings.Repeat("d", 32)}
	ctx := context.Background()
	p, err := engine.Publish(ctx, spec, c.id, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	a, err := engine.PublishV2(ctx, spec, c.alt, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c.pin, c.altPin = p.ManifestSHA256, a.ManifestSHA256
	c.chunkKey = "projects/project-a/chunks/raw/" + hash(data)
	if c.pin == c.altPin || len(c.f.read(c.chunkKey)) == 0 {
		t.Fatal("fixture publications are not distinct")
	}
	return c
}
func (c bucketWriterCase) manifestKey(id string) string {
	return "projects/project-a/publications/" + id + "/manifest-v1.json"
}

// restore runs the pinned restore every product read path uses (node restore,
// control-plane recovery verification) and reports scratch writes.
func (c bucketWriterCase) restore(version int, pin string) (int, error) {
	root, data := &countingScratch{data: make([]byte, len(c.root))}, &countingScratch{data: make([]byte, len(c.data))}
	_, err := c.engine.RestoreVersionedPinnedToScratch(context.Background(), c.spec, c.id, version, pin, root, data)
	if err == nil && (!bytes.Equal(root.data, c.root) || !bytes.Equal(data.data, c.data)) {
		return root.writes + data.writes, errors.New("restore returned different bytes without an error")
	}
	return root.writes + data.writes, err
}

// A second bucket writer that overwrites, deletes or rolls back an object is
// detected and refused by the pinned read; no altered byte is ever accepted.
func TestBucketWriterTamperAndRollbackRefusedOnPinnedRead(t *testing.T) {
	t.Run("baseline", func(t *testing.T) {
		c := newBucketWriterCase(t)
		if _, err := c.restore(snapshotexport.Version, c.pin); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("chunk_overwritten", func(t *testing.T) {
		c := newBucketWriterCase(t)
		corrupt := bytes.Clone(c.data)
		corrupt[0] ^= 0xff
		c.f.overwrite(c.chunkKey, corrupt)
		if _, err := c.restore(snapshotexport.Version, c.pin); !errors.Is(err, snapshotexport.ErrIntegrity) {
			t.Fatal("overwritten chunk accepted", err)
		}
		if _, err := c.engine.VerifyVersioned(context.Background(), c.spec, c.id, snapshotexport.Version); !errors.Is(err, snapshotexport.ErrIntegrity) {
			t.Fatal("verify accepted overwritten chunk", err)
		}
	})
	t.Run("chunk_rolled_back", func(t *testing.T) {
		c := newBucketWriterCase(t)
		corrupt := bytes.Clone(c.data)
		corrupt[len(corrupt)-1] ^= 0x01
		c.f.beneath(c.chunkKey, corrupt)
		c.f.rollback(c.chunkKey)
		if _, err := c.restore(snapshotexport.Version, c.pin); !errors.Is(err, snapshotexport.ErrIntegrity) {
			t.Fatal("rolled-back chunk accepted", err)
		}
	})
	t.Run("manifest_overwritten_with_other_valid_manifest", func(t *testing.T) {
		c := newBucketWriterCase(t)
		other := c.f.read(c.manifestKey(c.alt))
		c.f.overwrite(c.manifestKey(c.id), other)
		// The substitute is canonical and bound to the same source; only the
		// control-plane pin tells it apart.
		looked, err := c.engine.LookupVersioned(context.Background(), c.spec, c.id, snapshotexport.VersionV2)
		if err != nil || looked.ManifestSHA256 != c.altPin {
			t.Fatal("substitute manifest not source-bound as assumed", err)
		}
		for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
			if writes, err := c.restore(version, c.pin); !errors.Is(err, snapshotpublication.ErrConflict) || writes != 0 {
				t.Fatal("substituted manifest accepted or wrote scratch", version, writes, err)
			}
		}
	})
	t.Run("manifest_rolled_back_to_older_version", func(t *testing.T) {
		c := newBucketWriterCase(t)
		c.f.beneath(c.manifestKey(c.id), c.f.read(c.manifestKey(c.alt)))
		c.f.rollback(c.manifestKey(c.id))
		for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
			if writes, err := c.restore(version, c.pin); !errors.Is(err, snapshotpublication.ErrConflict) || writes != 0 {
				t.Fatal("rolled-back manifest accepted or wrote scratch", version, writes, err)
			}
		}
	})
	t.Run("manifest_deleted_then_version_restored", func(t *testing.T) {
		c := newBucketWriterCase(t)
		if err := c.store.Delete(context.Background(), c.manifestKey(c.id)); err != nil {
			t.Fatal(err)
		}
		if writes, err := c.restore(snapshotexport.Version, c.pin); !errors.Is(err, snapshotpublication.ErrNotFound) || writes != 0 {
			t.Fatal("deleted manifest not reported missing", writes, err)
		}
		// With versioning the deleted version survives under the delete
		// marker; removing the marker recovers the exact pinned publication.
		c.f.rollback(c.manifestKey(c.id))
		if _, err := c.restore(snapshotexport.Version, c.pin); err != nil {
			t.Fatal("recovered version not restorable", err)
		}
	})
}

// Collection is the one path that deletes. A rolled-back target or protector
// manifest stops it before the first deletion, so a rollback cannot turn into
// deletion of chunks another publication still needs.
func TestBucketWriterRollbackRetainsCollection(t *testing.T) {
	for _, tampered := range []string{"target", "protector"} {
		t.Run(tampered, func(t *testing.T) {
			c := newBucketWriterCase(t)
			protector := strings.Repeat("e", 32)
			ctx := context.Background()
			p, err := c.engine.Publish(ctx, c.spec, protector, bytes.NewReader(c.root), bytes.NewReader(c.data))
			if err != nil || p.ManifestSHA256 != c.pin {
				t.Fatal("same source must give the same v1 manifest", err)
			}
			key := c.manifestKey(c.id)
			if tampered == "protector" {
				key = c.manifestKey(protector)
			}
			c.f.beneath(key, c.f.read(c.manifestKey(c.alt)))
			c.f.rollback(key)
			plan := snapshotpublication.CollectionPlan{
				Target:     snapshotpublication.ManifestRef{ID: c.id, Version: snapshotexport.Version, Source: c.spec, ManifestSHA256: c.pin},
				Protectors: []snapshotpublication.ManifestRef{{ID: protector, Version: snapshotexport.Version, Source: c.spec, ManifestSHA256: c.pin}, {ID: c.alt, Version: snapshotexport.VersionV2, Source: c.spec, ManifestSHA256: c.altPin}},
			}
			_, err = c.engine.Collect(ctx, c.store, plan)
			if !errors.Is(err, snapshotpublication.ErrRetained) {
				t.Fatal("collection proceeded over a rolled-back manifest", err)
			}
			c.f.mu.Lock()
			deletes := c.f.deletes
			c.f.mu.Unlock()
			if deletes != 0 {
				t.Fatal("collection deleted after a rolled-back manifest", deletes)
			}
		})
	}
}
