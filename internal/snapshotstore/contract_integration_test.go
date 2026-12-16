//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Local S3-compatible contract. Requires an explicitly disposable loopback
// endpoint; without SHAPEBOX_TEST_S3_ENDPOINT the test skips, and a skipped
// run is not storage acceptance. Each run uses a fresh random prefix and removes
// everything it created, verifying absence by listing that prefix only.
type contractEnv struct {
	store  *Store
	raw    *s3.Client
	bucket string
	root   string // installation prefix with trailing slash
}

func contract(t *testing.T) contractEnv {
	t.Helper()
	settings, e := loadContractSettings(os.Getenv, true)
	if errors.Is(e, errContractNotConfigured) {
		t.Skip(e.Error())
	}
	if e != nil {
		t.Fatal(e)
	}
	bucket := settings.bucket
	var run [8]byte
	rand.Read(run[:])
	prefix := strings.TrimSuffix(contractRetentionRoot, "/") + "/" + hex.EncodeToString(run[:])
	store, e := New(settings.storeConfig(bucket, prefix), settings.provider())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(store.Close)
	raw, e := settings.rawClient()
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if _, e = raw.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); e != nil {
		if settings.tls {
			// A real provider's bucket is created by its administrator.
			t.Fatal("contract bucket not reachable over TLS (check endpoint, CA file and permissions)")
		}
		if _, e = raw.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); e != nil {
			t.Fatal("create contract bucket", e)
		}
	}
	if settings.tls {
		if e := requireDedicatedBucket(ctx, raw, bucket, contractRetentionRoot); e != nil {
			t.Fatal(e)
		}
	}
	env := contractEnv{store: store, raw: raw, bucket: bucket, root: prefix + "/"}
	t.Cleanup(func() { env.purge(t) })
	return env
}

// purge deletes only keys and uploads under this run's own random prefix (and
// its explicitly created sibling) and then verifies the prefix is empty.
func (c contractEnv) purge(t *testing.T) {
	ctx := context.Background()
	for _, prefix := range []string{c.root, strings.TrimSuffix(c.root, "/") + "-sibling/"} {
		uploads, e := c.raw.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(c.bucket), Prefix: aws.String(prefix)})
		if e == nil {
			for _, u := range uploads.Uploads {
				c.raw.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(c.bucket), Key: u.Key, UploadId: u.UploadId})
			}
		}
		// Large inventories span several listing pages; deleting while
		// listing from the start converges because every page is removed.
		for {
			objects, e := c.raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(c.bucket), Prefix: aws.String(prefix)})
			if e != nil {
				t.Error("cleanup list", e)
				break
			}
			for _, o := range objects.Contents {
				c.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(c.bucket), Key: o.Key})
			}
			if !aws.ToBool(objects.IsTruncated) || len(objects.Contents) == 0 {
				break
			}
		}
		if keys := c.list(t, prefix); len(keys) != 0 {
			t.Error("cleanup left objects", keys)
		}
	}
}
func (c contractEnv) list(t *testing.T, prefix string) []string {
	t.Helper()
	var keys []string
	input := &s3.ListObjectsV2Input{Bucket: aws.String(c.bucket), Prefix: aws.String(prefix)}
	for {
		out, e := c.raw.ListObjectsV2(context.Background(), input)
		if e != nil {
			t.Fatal(e)
		}
		for _, o := range out.Contents {
			keys = append(keys, strings.TrimPrefix(aws.ToString(o.Key), c.root))
		}
		if !aws.ToBool(out.IsTruncated) {
			return keys
		}
		input.ContinuationToken = out.NextContinuationToken
	}
}

func contractSource(snapshot string, root, data []byte) snapshotexport.SourceSpec {
	return snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: hash(data)}}
}

func TestContractCollectionRetainsSharedChunksOnRealS3(t *testing.T) {
	env := contract(t)
	ctx := context.Background()
	engine, e := snapshotpublication.New(env.store)
	if e != nil {
		t.Fatal(e)
	}
	// 8 MiB shared non-zero root chunk plus one zero chunk, and distinct data.
	shared := append(bytes.Repeat([]byte{7}, int(snapshotexport.ChunkBytes)), make([]byte, snapshotexport.ChunkBytes)...)
	dataA, dataB := []byte("contract-data-a"), []byte("contract-data-b")
	sa, sb := contractSource(strings.Repeat("1", 32), shared, dataA), contractSource(strings.Repeat("4", 32), shared, dataB)
	idA, idB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	pa, e := engine.Publish(ctx, sa, idA, bytes.NewReader(shared), bytes.NewReader(dataA))
	if e != nil {
		t.Fatal(e)
	}
	pb, e := engine.Publish(ctx, sb, idB, bytes.NewReader(shared), bytes.NewReader(dataB))
	if e != nil {
		t.Fatal(e)
	}
	if keys := env.list(t, env.root); len(keys) != 5 {
		t.Fatal("expected 3 chunks + 2 manifests", keys)
	}
	refA := snapshotpublication.ManifestRef{ID: idA, Version: 1, Source: sa, ManifestSHA256: pa.ManifestSHA256}
	refB := snapshotpublication.ManifestRef{ID: idB, Version: 1, Source: sb, ManifestSHA256: pb.ManifestSHA256}
	// A wrong protector pin retains everything.
	wrong := refB
	wrong.ManifestSHA256 = strings.Repeat("e", 64)
	if _, e = engine.Collect(ctx, env.store, snapshotpublication.CollectionPlan{Target: refA, Protectors: []snapshotpublication.ManifestRef{wrong}}); !errors.Is(e, snapshotpublication.ErrRetained) {
		t.Fatal("wrong pin not retained", e)
	}
	if keys := env.list(t, env.root); len(keys) != 5 {
		t.Fatal("deleted under uncertainty", keys)
	}
	report, e := engine.Collect(ctx, env.store, snapshotpublication.CollectionPlan{Target: refA, Protectors: []snapshotpublication.ManifestRef{refB}})
	if e != nil || report.DeletedChunks != 1 || report.RetainedSharedChunks != 1 || !report.ManifestDeleted || !report.ManifestAbsenceChecked {
		t.Fatalf("collect A: %+v %v", report, e)
	}
	if _, e = engine.Lookup(ctx, sa, idA); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("A manifest remains", e)
	}
	if _, e = engine.Verify(ctx, sb, idB); e != nil {
		t.Fatal("protector B no longer restores", e)
	}
	if report, e = engine.Collect(ctx, env.store, snapshotpublication.CollectionPlan{Target: refA, Protectors: []snapshotpublication.ManifestRef{refB}}); e != nil || !report.ManifestAbsentBefore {
		t.Fatal("replay", report, e)
	}
	if report, e = engine.Collect(ctx, env.store, snapshotpublication.CollectionPlan{Target: refB}); e != nil || report.DeletedChunks != 2 {
		t.Fatal("collect B", report, e)
	}
	if keys := env.list(t, env.root); len(keys) != 0 {
		t.Fatal("objects remain after final collection", keys)
	}
	// Deleting an absent owned key is success; unowned key shapes never reach S3.
	if e = env.store.Delete(ctx, "projects/project/chunks/raw/"+strings.Repeat("0", 64)); e != nil {
		t.Fatal(e)
	}
	if e = env.store.Delete(ctx, "projects/project/other"); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}

// Provider-neutral: MinIO matches a multipart listing prefix only as an exact
// object name (SNP-55), so uploads are found and cleaned up by exact key.
func TestContractMultipartCleanupOwnedOnlyOnRealS3(t *testing.T) {
	env := contract(t)
	ctx := context.Background()
	ids := map[string]string{}
	create := func(key string) {
		out, e := env.raw.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(env.bucket), Key: aws.String(key)})
		if e != nil {
			t.Fatal("create multipart", e)
		}
		ids[key] = aws.ToString(out.UploadId)
		t.Cleanup(func() {
			env.raw.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{Bucket: aws.String(env.bucket), Key: aws.String(key), UploadId: out.UploadId})
		})
	}
	present := func(key string) bool {
		out, e := env.raw.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(env.bucket), Prefix: aws.String(key)})
		if e != nil {
			t.Fatal(e)
		}
		for _, u := range out.Uploads {
			if aws.ToString(u.Key) == key && aws.ToString(u.UploadId) == ids[key] {
				return true
			}
		}
		return false
	}
	rel := "projects/project/chunks/raw/" + strings.Repeat("c", 64)
	base := strings.TrimSuffix(env.root, "/")
	owned := env.root + rel
	unknown := env.root + "projects/project/scratch/file"
	// Publication-shaped keys of other installations whose prefixes share
	// text with this one (install-abc vs install-abcd), never owned.
	foreign := []string{base + "-sibling/" + rel, base + "d/" + rel, base + rel, strings.ToUpper(env.root) + rel, "other-installation/" + env.root + rel}
	// Under this prefix but not publication-shaped: an upper-case digest and
	// another installation nested below this one.
	lookalike := []string{env.root + "projects/project/chunks/raw/" + strings.Repeat("C", 64), env.root + env.root + rel}
	create(owned)
	create(unknown)
	for _, key := range append(append([]string(nil), foreign...), lookalike...) {
		create(key)
	}
	// Fresh uploads are never aborted at the real clock.
	report, e := env.store.AbortStaleMultipartUploads(ctx, MinMultipartAge)
	if e != nil || report.Aborted != 0 || report.SkippedRecent != 1 || report.SkippedForeign != 3 || report.Listed != 4 || report.Truncated {
		t.Fatalf("fresh sweep %+v %v", report, e)
	}
	// Advance only this store's clock past the minimum age.
	env.store.now = func() time.Time { return time.Now().Add(2 * MinMultipartAge) }
	report, e = env.store.AbortStaleMultipartUploads(ctx, MinMultipartAge)
	if e != nil || report.Aborted != 1 || report.SkippedForeign != 3 || report.Listed != 4 || report.Truncated {
		t.Fatalf("stale sweep %+v %v", report, e)
	}
	t.Logf("stale sweep %+v", report)
	if present(owned) || !present(unknown) {
		t.Fatal("owned stale upload not aborted, or unknown shape aborted")
	}
	for _, key := range append(append([]string(nil), foreign...), lookalike...) {
		if !present(key) {
			t.Fatal("foreign upload aborted", key)
		}
	}
}

// Sweep collection of a canceled upload whose chunk keys are unknown: only
// project chunk keys that no present manifest references are deleted, and the
// listing never crosses into a sibling installation prefix or another project.
func TestContractSweepCollectsCanceledUploadDebtOnRealS3(t *testing.T) {
	env := contract(t)
	ctx := context.Background()
	engine, e := snapshotpublication.New(env.store)
	if e != nil {
		t.Fatal(e)
	}
	shared := bytes.Repeat([]byte{5}, 4096)
	dataA, partial := []byte("sweep-data-a"), []byte("sweep-partial-c")
	sa := contractSource(strings.Repeat("1", 32), shared, dataA)
	idA, idC := strings.Repeat("a", 32), strings.Repeat("c", 32)
	pa, e := engine.Publish(ctx, sa, idA, bytes.NewReader(shared), bytes.NewReader(dataA))
	if e != nil {
		t.Fatal(e)
	}
	put := func(key string, body []byte) {
		t.Helper()
		if _, e := env.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(env.bucket), Key: aws.String(key), Body: bytes.NewReader(body)}); e != nil {
			t.Fatal(e)
		}
	}
	// The canceled upload wrote one unique chunk and re-wrote the shared one.
	unique := "projects/project/chunks/raw/" + hash(partial)
	put(env.root+unique, partial)
	// Never swept: another project's orphan, a sibling installation's chunk with
	// an identical relative key, and an unknown key shape under the chunk prefix.
	put(env.root+"projects/project2/chunks/raw/"+hash(partial), partial)
	sibling := strings.TrimSuffix(env.root, "/") + "-sibling/" + unique
	put(sibling, partial)
	put(env.root+"projects/project/chunks/raw/notes", []byte("x"))
	sc := contractSource(strings.Repeat("3", 32), shared, partial)
	plan := snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: idC, Version: 1, Source: sc}, Protectors: []snapshotpublication.ManifestRef{{ID: idA, Version: 1, Source: sa, ManifestSHA256: pa.ManifestSHA256}}, Sweep: true}
	report, e := engine.Collect(ctx, env.store, plan)
	if e != nil || !report.Sweep || !report.ManifestAbsentBefore || report.DeletedChunks != 1 || report.RetainedSharedChunks != 2 || report.ProtectorsRead != 1 {
		t.Fatalf("sweep %+v %v", report, e)
	}
	keys := map[string]bool{}
	for _, k := range env.list(t, env.root) {
		keys[k] = true
	}
	if keys[unique] || !keys["projects/project2/chunks/raw/"+hash(partial)] || !keys["projects/project/chunks/raw/notes"] || len(env.list(t, sibling)) != 1 {
		t.Fatal("sweep scope", keys)
	}
	if _, e = engine.Verify(ctx, sa, idA); e != nil {
		t.Fatal("protector no longer restores", e)
	}
	if report, e = engine.Collect(ctx, env.store, plan); e != nil || report.DeletedChunks != 0 {
		t.Fatal("replay", report, e)
	}
}

// S3 permits simultaneous upload IDs and an already committed object under
// the same key. Cleanup must distinguish all three.
func TestContractMultipartConcurrentIDsOnRealS3(t *testing.T) {
	env := contract(t)
	ctx := t.Context()
	data := []byte("existing committed chunk")
	rel := key(data)
	object := env.root + rel
	if err := env.store.PutIfAbsent(ctx, rel, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]bool)
	for range 2 {
		upload, err := env.raw.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(env.bucket), Key: aws.String(object)})
		if err != nil {
			t.Fatal("create concurrent multipart", err)
		}
		id := aws.ToString(upload.UploadId)
		if id == "" || ids[id] {
			t.Fatal("missing or reused multipart identity")
		}
		ids[id] = true
		t.Cleanup(func() {
			env.raw.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{Bucket: aws.String(env.bucket), Key: aws.String(object), UploadId: aws.String(id)})
		})
	}
	check := func(want int) {
		t.Helper()
		list, err := env.raw.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(env.bucket), Prefix: aws.String(object)})
		if err != nil || list.IsTruncated == nil || *list.IsTruncated || len(list.Uploads) != want {
			t.Fatal("unexpected multipart inventory", want, err)
		}
		seen := map[string]bool{}
		for _, u := range list.Uploads {
			id := aws.ToString(u.UploadId)
			if aws.ToString(u.Key) != object || !ids[id] || seen[id] {
				t.Fatal("unexpected upload identity")
			}
			seen[id] = true
		}
	}
	check(2)
	for i, want := range []struct{ listed, aborted int }{{2, 0}, {2, 2}, {0, 0}} {
		if i == 1 {
			env.store.now = func() time.Time { return time.Now().Add(2 * MinMultipartAge) }
		}
		report, err := env.store.AbortStaleMultipartUploads(ctx, MinMultipartAge)
		if err != nil || report.Aborted != want.aborted || report.Listed != want.listed || report.AlreadyAbsent != 0 || report.Truncated || report.SkippedRecent != want.listed-want.aborted {
			t.Fatalf("sweep %d: %+v %v", i, report, err)
		}
		check(report.SkippedRecent)
	}
	r, err := env.store.Open(ctx, rel)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.LimitReader(r, int64(len(data)+1)))
	if closeErr := r.Close(); err != nil || closeErr != nil || !bytes.Equal(got, data) {
		t.Fatal("committed object changed", err, closeErr)
	}
}
