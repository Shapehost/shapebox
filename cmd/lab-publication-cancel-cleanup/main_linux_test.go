//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func fixture() (record, publicationconfig.Destination, machines.PublicationBackend) {
	d := publicationconfig.Destination{Version: 1, ID: "local-lab-service-split-012345abcdef", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "publication-worker/service-split-012345abcdef", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	identity, _ := d.Identity()
	now := time.Now().UTC()
	hash := strings.Repeat("a", 64)
	p := machines.SnapshotPublication{ID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), CancelOperationID: strings.Repeat("3", 32), ProjectID: "project", SnapshotID: strings.Repeat("4", 32), SourceManifestSHA256: hash, Backend: identity, State: "canceled_dispatched", RemoteCleanupRequired: true, DispatchStartedAt: &now, CanceledAt: &now, CreatedAt: now, Source: snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("4", 32), SourceManifestSHA256: hash, Root: snapshotexport.DiskSpec{Bytes: 2 << 30, SHA256: hash}, Data: snapshotexport.DiskSpec{Bytes: 1 << 30, SHA256: hash}}}
	return record{Publication: p, ChunkSHA256: []string{hash}, FirstObservedChunkSHA256: hash}, d, identity
}
func TestValidationExactCanceledLabIdentity(t *testing.T) {
	r, d, id := fixture()
	keys, e := validate(r, d, id)
	if e != nil || len(keys) != 2 || !strings.HasSuffix(keys[0], "/manifest-v1.json") {
		t.Fatal(keys, e)
	}
	for _, kind := range []string{"state", "debt", "cancel", "source", "backend", "prefix", "id", "duplicate", "hash", "first", "bound"} {
		t.Run(kind, func(t *testing.T) {
			r, d, id := fixture()
			switch kind {
			case "state":
				r.Publication.State = "canceling"
			case "debt":
				r.Publication.RemoteCleanupRequired = false
			case "cancel":
				r.Publication.CancelOperationID = ""
			case "source":
				r.Publication.Source.ProjectID = "other"
			case "backend":
				r.Publication.Backend.ConfigSHA256 = strings.Repeat("b", 64)
			case "prefix":
				d.Prefix = "publication-worker/shared"
			case "id":
				d.ID = "different"
				id, _ = d.Identity()
				r.Publication.Backend = id
			case "duplicate":
				r.ChunkSHA256 = append(r.ChunkSHA256, r.ChunkSHA256[0])
			case "hash":
				r.ChunkSHA256 = []string{"../other"}
			case "first":
				r.FirstObservedChunkSHA256 = strings.Repeat("b", 64)
			case "bound":
				r.ChunkSHA256 = make([]string, 385)
			}
			if _, e := validate(r, d, id); e == nil {
				t.Fatal("accepted", kind)
			}
		})
	}
}

type fakeStore struct {
	objects map[string]bool
	failure error
}

func (f *fakeStore) Open(_ context.Context, key string) (io.ReadCloser, error) {
	if f.failure != nil {
		return nil, f.failure
	}
	if !f.objects[key] {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(strings.NewReader("object")), nil
}
func TestCleanupManifestFirstExactKeysAndAbsentReplay(t *testing.T) {
	keys := []string{"manifest", "chunk-a", "chunk-b"}
	f := &fakeStore{objects: map[string]bool{"manifest": true, "chunk-a": true, "unrelated": true}}
	var deleted []string
	remove := func(_ context.Context, key string) error {
		deleted = append(deleted, key)
		delete(f.objects, key)
		return nil
	}
	count, e := cleanup(context.Background(), f, remove, keys)
	if e != nil || count != 2 || strings.Join(deleted, ",") != "manifest,chunk-a,chunk-b" || !f.objects["unrelated"] {
		t.Fatal(count, deleted, e)
	}
	count, e = cleanup(context.Background(), f, remove, keys)
	if e != nil || count != 0 {
		t.Fatal("replay", count, e)
	}
}
func TestCleanupFailsClosedOnReadDeleteAndStillPresent(t *testing.T) {
	for _, kind := range []string{"read", "delete", "present"} {
		t.Run(kind, func(t *testing.T) {
			f := &fakeStore{objects: map[string]bool{"key": true}}
			calls := 0
			if kind == "read" {
				f.failure = errors.New("unavailable")
			}
			_, e := cleanup(context.Background(), f, func(context.Context, string) error {
				calls++
				if kind == "delete" {
					return errors.New("denied")
				}
				return nil
			}, []string{"key"})
			if e == nil {
				t.Fatal("accepted", kind)
			}
			if kind == "read" && calls != 0 {
				t.Fatal("deleted after uncertain read")
			}
		})
	}
}
