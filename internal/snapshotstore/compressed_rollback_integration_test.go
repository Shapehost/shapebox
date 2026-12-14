//go:build integration

package snapshotstore

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// A delete marker can hide a corrupt version. Removing only the marker
// must not make a compressed publication restorable.
func TestContractBucketVersionedCompressedRollback(t *testing.T) {
	p := protectionContract(t)
	ctx := t.Context()
	bucket := p.bucket(t, false)
	if _, err := p.raw.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bucket), VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	}); err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	env := contractEnv{store: p.store(t, bucket), raw: p.raw, bucket: bucket, root: "sec04/"}
	ref := publishContractPair(t, env.store, func() []string { return env.list(t, env.root) }, source, snapshotexport.VersionV2)
	env.store.Close()
	if err := os.RemoveAll(source); err != nil {
		t.Fatal(err)
	}

	restore := func(want error) snapshotpublication.VersionedPublication {
		t.Helper()
		engine, err := snapshotpublication.New(p.store(t, bucket))
		if err != nil {
			t.Fatal(err)
		}
		root := scratch(bytes.Repeat([]byte{0xff}, int(ref.Source.Root.Bytes)))
		data := scratch(bytes.Repeat([]byte{0xff}, int(ref.Source.Data.Bytes)))
		got, err := engine.RestoreVersionedPinnedToScratch(ctx, ref.Source, ref.ID, ref.Version, ref.ManifestSHA256, root, data)
		if want != nil {
			if !errors.Is(err, want) || got != (snapshotpublication.VersionedPublication{}) {
				t.Fatalf("want empty result and %v, got error %v", want, err)
			}
			manifest, lookupErr := engine.LookupVersioned(ctx, ref.Source, ref.ID, ref.Version)
			if lookupErr != nil || manifest.ManifestSHA256 != ref.ManifestSHA256 {
				t.Fatal("chunk fault obscured the pinned manifest", lookupErr)
			}
		} else if err != nil || got.ID != ref.ID || got.Version != ref.Version || got.ManifestSHA256 != ref.ManifestSHA256 ||
			got.V2 == nil || len(got.V2.Data.Extents) != 1 || hash(root) != ref.Source.Root.SHA256 || hash(data) != ref.Source.Data.SHA256 {
			t.Fatalf("did not recover the pinned pair: %v", err)
		}
		return got
	}
	extent := restore(nil).V2.Data.Extents[0]
	if extent.Encoding != "gzip" || extent.StoredBytes <= 0 {
		t.Fatal("expected compressed data")
	}
	key := aws.String(env.root + "projects/" + ref.Source.ProjectID + "/chunks/gzip/" + extent.StoredSHA256)
	// A successful byte comparison alone cannot show whether the provider
	// exposed the original immutable version or another copy of its bytes.
	currentVersion := func() string {
		t.Helper()
		head, err := p.raw.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: key})
		if err != nil || aws.ToString(head.VersionId) == "" || *head.VersionId == "null" {
			t.Fatal("chunk lacks a current version", err)
		}
		return *head.VersionId
	}
	original := currentVersion()
	bad, err := p.raw.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: key, Body: bytes.NewReader(make([]byte, extent.StoredBytes)),
	})
	if err != nil || aws.ToString(bad.VersionId) == "" || *bad.VersionId == "null" ||
		*bad.VersionId == original || currentVersion() != *bad.VersionId {
		t.Fatal("overwrite did not produce a version", err)
	}
	restore(snapshotexport.ErrIntegrity)
	marker, err := p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: key})
	if err != nil || !aws.ToBool(marker.DeleteMarker) || aws.ToString(marker.VersionId) == "" || *marker.VersionId == "null" ||
		*marker.VersionId == original || *marker.VersionId == *bad.VersionId {
		t.Fatal("delete did not produce a distinct marker", err)
	}
	restore(snapshotpublication.ErrNotFound)
	removeVersion := func(version *string) {
		t.Helper()
		if _, err := p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: key, VersionId: version}); err != nil {
			t.Fatal(err)
		}
	}
	removeVersion(marker.VersionId)
	if currentVersion() != *bad.VersionId {
		t.Fatal("marker removal did not expose the corrupt version")
	}
	restore(snapshotexport.ErrIntegrity)
	removeVersion(bad.VersionId)
	if currentVersion() != original {
		t.Fatal("rollback did not restore the original version")
	}
	restore(nil)
}
