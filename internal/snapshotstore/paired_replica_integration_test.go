//go:build integration

package snapshotstore

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Exercise a second, disposable store with a fresh prefix. The test copies
// synthetic objects explicitly. Production replication is not assumed.
func TestContractPairedReplicaRecovery(t *testing.T) {
	const replicaEnv = "SHAPEBOX_TEST_S3_REPLICA_ENDPOINT"
	primary, replica := os.Getenv(envEndpoint), os.Getenv(replicaEnv)
	if primary == "" || replica == "" || os.Getenv(envTLS) != "" {
		t.Skip("requires two disposable loopback S3 endpoints")
	}
	if primary == replica {
		t.Fatal("use a distinct replica endpoint")
	}
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			src := contract(t)
			t.Setenv(envEndpoint, replica)
			dst := contract(t)
			dir := t.TempDir()
			ref := publishContractPair(t, src.store, func() []string { return src.list(t, src.root) }, dir, version)
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			engine, err := snapshotpublication.New(dst.store)
			if err != nil {
				t.Fatal(err)
			}
			var manifestKey string
			var manifest []byte
			for _, key := range src.list(t, src.root) {
				body, err := src.store.Open(t.Context(), key)
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(body)
				closeErr := body.Close()
				if err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
				if manifestPattern.MatchString(key) {
					manifestKey, manifest = key, b
					continue
				}
				if err := dst.store.PutIfAbsent(t.Context(), key, bytes.NewReader(b), int64(len(b))); err != nil {
					t.Fatal(err)
				}
			}
			if hash(manifest) != ref.ManifestSHA256 || len(dst.list(t, dst.root)) != 2 {
				t.Fatal("expected pinned manifest and two copied chunks")
			}
			if len(dst.list(t, src.root)) != 0 || len(src.list(t, dst.root)) != 0 {
				t.Fatal("the endpoints share a bucket namespace")
			}
			src.store.Close()
			src.purge(t)
			if t.Failed() {
				return
			}
			if _, err := engine.LookupVersioned(t.Context(), ref.Source, ref.ID, version); !errors.Is(err, snapshotpublication.ErrNotFound) {
				t.Fatalf("incomplete replica visible: %v", err)
			}
			if err := dst.store.PutIfAbsent(t.Context(), manifestKey, bytes.NewReader(manifest), int64(len(manifest))); err != nil {
				t.Fatal(err)
			}
			dst.store.Close()
			restoreContractPair(t, dst.root, ref, nil)
			if len(dst.list(t, dst.root)) != 3 || len(src.list(t, src.root)) != 0 {
				t.Fatal("unexpected object inventory after recovery")
			}
		})
	}
}
