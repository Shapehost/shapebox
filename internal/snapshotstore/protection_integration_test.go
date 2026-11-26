//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

// SEC-04 against a disposable local S3-compatible provider (the same opt-in
// AGENTS_CLOUD_TEST_S3_* endpoint as the retention contract). Each run creates
// its own randomly named buckets and removes every version and the buckets
// afterwards. A skipped run is not provider qualification.
type protectionProvider struct {
	raw      *s3.Client
	endpoint string
	provider aws.CredentialsProvider
}

func protectionContract(t *testing.T) protectionProvider {
	t.Helper()
	endpoint := os.Getenv("AGENTS_CLOUD_TEST_S3_ENDPOINT")
	access, secret := os.Getenv("AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID"), os.Getenv("AGENTS_CLOUD_TEST_S3_SECRET_ACCESS_KEY")
	if endpoint == "" {
		t.Skip("AGENTS_CLOUD_TEST_S3_ENDPOINT not set; bucket protection not exercised")
	}
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") || access == "" || secret == "" {
		t.Fatal("contract requires an explicit loopback endpoint and credentials")
	}
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret, Source: "contract-test"}, nil
	})
	return protectionProvider{raw: s3.New(s3.Options{Region: "us-east-1", Credentials: provider, BaseEndpoint: aws.String(endpoint), UsePathStyle: true}), endpoint: endpoint, provider: provider}
}

// bucket creates a fresh bucket and registers removal of every version,
// delete marker and the bucket itself.
func (p protectionProvider) bucket(t *testing.T, lock bool) string {
	t.Helper()
	var run [6]byte
	rand.Read(run[:])
	name := "sec04-" + hex.EncodeToString(run[:])
	ctx := context.Background()
	if _, e := p.raw.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(name), ObjectLockEnabledForBucket: aws.Bool(lock)}); e != nil {
		t.Fatal("create bucket", e)
	}
	t.Cleanup(func() {
		versions, e := p.raw.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(name)})
		if e == nil {
			for _, v := range versions.Versions {
				p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(name), Key: v.Key, VersionId: v.VersionId, BypassGovernanceRetention: aws.Bool(true)})
			}
			for _, m := range versions.DeleteMarkers {
				p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(name), Key: m.Key, VersionId: m.VersionId})
			}
		}
		if _, e := p.raw.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(name)}); e != nil {
			t.Error("cleanup bucket", e)
		}
	})
	return name
}
func (p protectionProvider) store(t *testing.T, bucket string) *Store {
	t.Helper()
	s, e := New(Config{Bucket: bucket, Prefix: "sec04", Region: "us-east-1", Endpoint: p.endpoint, AllowLoopbackHTTP: true}, p.provider)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s
}

func TestContractBucketProtectionReportsProvider(t *testing.T) {
	p := protectionContract(t)
	ctx := context.Background()
	plain := p.bucket(t, false)
	s := p.store(t, plain)
	got, e := s.BucketProtection(ctx)
	if e != nil || got != (BucketProtection{Versioning: ProtectionNotEnabled, ObjectLock: ProtectionNotEnabled}) {
		t.Fatal("new bucket", got, e)
	}
	if _, e = p.raw.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(plain), VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); e != nil {
		t.Fatal(e)
	}
	if got, e = s.BucketProtection(ctx); e != nil || got != (BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionNotEnabled}) {
		t.Fatal("versioned bucket", got, e)
	}
	if _, e = p.raw.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(plain), VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended}}); e != nil {
		t.Fatal(e)
	}
	if got, e = s.BucketProtection(ctx); e != nil || got.Versioning != ProtectionNotEnabled {
		t.Fatal("suspended bucket", got, e)
	}

	locked := p.bucket(t, true)
	s = p.store(t, locked)
	if got, e = s.BucketProtection(ctx); e != nil || got != (BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionNotEnabled}) {
		t.Fatal("object lock without a default rule", got, e)
	}
	if _, e = p.raw.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{Bucket: aws.String(locked), ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled, Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeGovernance, Days: aws.Int32(1)}}}}); e != nil {
		t.Fatal(e)
	}
	if got, e = s.BucketProtection(ctx); e != nil || got != (BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionEnabled, ObjectLockMode: "GOVERNANCE"}) {
		t.Fatal("object lock with default rule", got, e)
	}
}

// A second writer on a real versioned bucket: an overwritten chunk is refused;
// removing the attacker's version restores the pinned publication; a deleted
// manifest is reported missing and recovered by removing the delete marker.
func TestContractBucketWriterOnVersionedBucket(t *testing.T) {
	p := protectionContract(t)
	ctx := context.Background()
	bucket := p.bucket(t, false)
	if _, e := p.raw.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(bucket), VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); e != nil {
		t.Fatal(e)
	}
	s := p.store(t, bucket)
	engine, e := snapshotpublication.New(s)
	if e != nil {
		t.Fatal(e)
	}
	root := append(bytes.Repeat([]byte("root-"), int(snapshotexport.ChunkBytes/5+1))[:snapshotexport.ChunkBytes], []byte("captured-root-tail")...)
	data := []byte("captured-data")
	spec := snapshotexport.SourceSpec{ProjectID: "project-a", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: strings.Repeat("b", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: hash(data)}}
	id := strings.Repeat("c", 32)
	published, e := engine.Publish(ctx, spec, id, bytes.NewReader(root), bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	restore := func() error {
		_, err := engine.RestoreVersionedPinnedToScratch(ctx, spec, id, snapshotexport.Version, published.ManifestSHA256, scratch(make([]byte, len(root))), scratch(make([]byte, len(data))))
		return err
	}
	chunk := "sec04/projects/project-a/chunks/raw/" + hash(data)
	corrupt := bytes.Clone(data)
	corrupt[0] ^= 0xff
	put, e := p.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(chunk), Body: bytes.NewReader(corrupt)})
	if e != nil || put.VersionId == nil {
		t.Fatal("second writer overwrite", e)
	}
	if e = restore(); !errors.Is(e, snapshotexport.ErrIntegrity) {
		t.Fatal("overwritten chunk accepted", e)
	}
	if _, e = p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(chunk), VersionId: put.VersionId}); e != nil {
		t.Fatal(e)
	}
	if e = restore(); e != nil {
		t.Fatal("previous version not restorable", e)
	}
	manifest := "projects/project-a/publications/" + id + "/manifest-v1.json"
	if e = s.Delete(ctx, manifest); e != nil {
		t.Fatal(e)
	}
	if e = restore(); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("deleted manifest not reported missing", e)
	}
	versions, e := p.raw.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String("sec04/" + manifest)})
	if e != nil || len(versions.DeleteMarkers) != 1 || len(versions.Versions) != 1 {
		t.Fatal("delete did not leave exactly one marker over one version", e)
	}
	if _, e = p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: versions.DeleteMarkers[0].Key, VersionId: versions.DeleteMarkers[0].VersionId}); e != nil {
		t.Fatal(e)
	}
	if e = restore(); e != nil {
		t.Fatal("undeleted publication not restorable", e)
	}
}
