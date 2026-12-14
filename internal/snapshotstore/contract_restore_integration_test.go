//go:build integration

package snapshotstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Only the pinned metadata and provider coordinates cross the restore boundary.
// Error paths discard both files even if reconstruction already wrote the root.
func restoreContractPair(t *testing.T, prefix string, ref snapshotpublication.ManifestRef, want error) snapshotpublication.VersionedPublication {
	t.Helper()
	settings, err := loadContractSettings(os.Getenv, true)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(settings.storeConfig(settings.bucket, strings.TrimSuffix(prefix, "/")), settings.provider())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	}()
	scratchFile := func(name string, size int64) *os.File {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		// Poison the whole destination so a skipped zero extent is observable.
		if _, err := f.Write(bytes.Repeat([]byte{0xff}, int(size))); err != nil {
			f.Close()
			t.Fatal(err)
		}
		return f
	}
	root := scratchFile("root", ref.Source.Root.Bytes)
	defer root.Close()
	data := scratchFile("data", ref.Source.Data.Bytes)
	defer data.Close()
	p, err := engine.RestoreVersionedPinnedToScratch(t.Context(), ref.Source, ref.ID, ref.Version, ref.ManifestSHA256, root, data)
	if want != nil {
		if !errors.Is(err, want) || p != (snapshotpublication.VersionedPublication{}) {
			t.Fatalf("expected empty result and %v, got %v and %v", want, p, err)
		}
		if m, e := engine.LookupVersioned(t.Context(), ref.Source, ref.ID, ref.Version); e != nil || m.ManifestSHA256 != ref.ManifestSHA256 {
			t.Fatalf("manifest lost during chunk fault: %v", e)
		}
		return p
	}
	if err != nil || p.ManifestSHA256 != ref.ManifestSHA256 || p.ID != ref.ID || p.Version != ref.Version {
		t.Fatalf("pinned restore failed or changed identity: %v", err)
	}
	for f, spec := range map[*os.File]snapshotexport.DiskSpec{root: ref.Source.Root, data: ref.Source.Data} {
		b, err := os.ReadFile(f.Name())
		if err != nil || int64(len(b)) != spec.Bytes || hash(b) != spec.SHA256 {
			t.Fatalf("wrong restored %s size or digest: %v", filepath.Base(f.Name()), err)
		}
	}
	return p
}

func TestContractPairedDiskRestoreWithoutSourceOnRealS3(t *testing.T) {
	if os.Getenv(envEndpoint) == "" {
		t.Skip(errContractNotConfigured.Error())
	}
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			env := contract(t)
			dir := t.TempDir()
			ref := publishContractPair(t, env.store, func() []string { return env.list(t, env.root) }, dir, version)
			env.store.Close()
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("source still accessible", err)
			}
			p := restoreContractPair(t, env.root, ref, nil)
			encoding, sha, size := "raw", ref.Source.Data.SHA256, ref.Source.Data.Bytes
			if version == snapshotexport.VersionV2 {
				extent := p.V2.Data.Extents[0]
				if extent.Encoding != "gzip" {
					t.Fatal("expected compressed data chunk")
				}
				encoding, sha, size = extent.Encoding, extent.StoredSHA256, extent.StoredBytes
			}
			// Fault only this run's unique data chunk, leaving the manifest and root intact.
			key := env.root + "projects/" + ref.Source.ProjectID + "/chunks/" + encoding + "/" + sha
			if _, err := env.raw.PutObject(t.Context(), &s3.PutObjectInput{Bucket: aws.String(env.bucket), Key: aws.String(key), Body: bytes.NewReader(make([]byte, size))}); err != nil {
				t.Fatal(err)
			}
			restoreContractPair(t, env.root, ref, snapshotexport.ErrIntegrity)
			if _, err := env.raw.DeleteObject(t.Context(), &s3.DeleteObjectInput{Bucket: aws.String(env.bucket), Key: aws.String(key)}); err != nil {
				t.Fatal(err)
			}
			restoreContractPair(t, env.root, ref, snapshotpublication.ErrNotFound)
		})
	}
}
