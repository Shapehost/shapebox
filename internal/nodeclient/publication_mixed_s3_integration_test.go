//go:build integration && linux

package nodeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// Synthetic dispatch only. The real worker and store run against a disposable
// loopback bucket, with the provider outside the worker's memory cgroup.
func TestPublicationWorkerMixedRecoveryOnRealS3(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_S3_MIXED_WORKER") != "1" {
		t.Skip("requires disposable loopback S3")
	}
	endpoint, bucket := os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT"), os.Getenv("SHAPEBOX_TEST_S3_BUCKET")
	access, secret := os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY_ID"), os.Getenv("SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY")
	if !regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{0,4}$`).MatchString(endpoint) || bucket == "" || access == "" || secret == "" || os.Getenv("SHAPEBOX_TEST_S3_TLS") != "" {
		t.Fatal("requires loopback settings without TLS")
	}
	creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret, Source: "test"}, nil
	})
	cfg := snapshotstore.Config{Bucket: bucket, Prefix: "mixed-" + rand.Text(), Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}
	store, err := snapshotstore.New(cfg, creds)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	raw := s3.New(s3.Options{Region: cfg.Region, Credentials: creds, BaseEndpoint: aws.String(endpoint), UsePathStyle: true, RetryMaxAttempts: 1, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired})
	ctx := t.Context()
	if _, err := raw.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &bucket}); err != nil {
		if _, err := raw.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
			t.Fatal(err)
		}
	}
	// Plain DELETE and ListObjectsV2 cannot prove cleanup if a bucket
	// retains hidden versions or delete markers, even with versioning suspended.
	versioning, err := raw.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &bucket})
	if err != nil || versioning.Status != "" {
		t.Fatal("requires a never-versioned bucket", err)
	}
	root, data := bytes.Repeat([]byte{7}, int(snapshotexport.ChunkBytes)), make([]byte, snapshotexport.ChunkBytes)
	rand.Read(data)
	command := nodePublicationCommand()
	_, capture := nodeSnapshotFixture()
	m := *capture.Manifest
	m.Command.InitrdSHA256 = m.Command.KernelSHA256
	m.Root = hostruntime.SnapshotDisk{Bytes: int64(len(root)), SHA256: publicationHash(root)}
	m.Data = hostruntime.SnapshotDisk{Bytes: int64(len(data)), SHA256: publicationHash(data)}
	restore := hostruntime.PublicationRestoreSource{Snapshot: m, PublicationID: command.PublicationID, BackendID: command.BackendID, BackendScope: command.BackendScope, BackendConfigSHA256: command.BackendConfigSHA256, PublicationFormat: nodeV2Format()}
	source := restore.SourceSpec()
	command.Source = source
	command.SnapshotID = source.SnapshotID
	command.SnapshotManifestSHA256 = source.SourceManifestSHA256
	prefix := cfg.Prefix + "/projects/" + command.ProjectID + "/"
	list := func() []string {
		out, err := raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix})
		if err != nil || aws.ToBool(out.IsTruncated) {
			t.Fatal("list run prefix", err)
		}
		var keys []string
		for _, o := range out.Contents {
			keys = append(keys, aws.ToString(o.Key))
		}
		return keys
	}
	if len(list()) != 0 {
		t.Fatal("nonempty fixture prefix")
	}
	backend := &publicationTestBackend{store: store}
	defer func() {
		for _, key := range backend.storedKeys {
			if _, err := raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: aws.String(cfg.Prefix + "/" + key)}); err != nil {
				t.Error(err)
			}
		}
		if len(list()) != 0 {
			t.Error("fixture objects remain")
		}
	}()
	pin := runPublicationRecovery(t, "manifest_v2", command, backend, root, data)
	if backend.putAttempts != 3 || len(list()) != 3 || len(backend.storedKeys) != 3 {
		t.Fatal("unexpected object or replay count")
	}
	fresh, err := snapshotstore.New(cfg, creds)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	// Import the released publication through a second client. Lose the
	// helper seal response and recover without any backend on reopen.
	restore.PublicationManifestSHA256 = pin
	runPinnedImport(t, "seal_reply", restoreCommandForSource(t, restore), fresh)
	engine, err := snapshotpublication.New(fresh)
	if err != nil {
		t.Fatal(err)
	}
	scratch := func(name string) *os.File {
		f, err := os.Create(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	r, d := scratch("root"), scratch("data")
	got, err := engine.RestoreVersionedPinnedToScratch(ctx, source, command.PublicationID, snapshotexport.VersionV2, pin, r, d)
	if err != nil || got.ManifestSHA256 != pin || got.V2 == nil || len(got.V2.Root.Extents) != 1 || len(got.V2.Data.Extents) != 1 || got.V2.Root.Extents[0].Encoding != "gzip" || got.V2.Data.Extents[0].Encoding != "raw" {
		t.Fatal("mixed restore", err)
	}
	for f, spec := range map[*os.File]snapshotexport.DiskSpec{r: source.Root, d: source.Data} {
		b, err := os.ReadFile(f.Name())
		if err != nil || int64(len(b)) != spec.Bytes || publicationHash(b) != spec.SHA256 {
			t.Fatal("scratch verification", err)
		}
	}
	t.Logf("root=%s data=%s manifest=%s", source.Root.SHA256, source.Data.SHA256, pin)
}
