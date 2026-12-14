//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// SNP-14 storage-full contract. It FILLS the provider, so it runs only with
// SHAPEBOX_TEST_S3_STORAGE_FULL=1 against a disposable loopback server
// whose data directory is a small dedicated filesystem (a tmpfs). TLS mode is
// refused: this test must never run against a shared or real provider.
//
// Optional SHAPEBOX_TEST_S3_STORAGE_FULL_VACUUM_URL is a loopback HTTP URL
// the test GETs after freeing space and before each retry (SeaweedFS reclaims deleted needles only
// on volume vacuum, e.g. http://127.0.0.1:9333/vol/vacuum?garbageThreshold=0.0001).
//
// Asserted (fail-closed properties): a publication that cannot be stored
// returns an error and leaves no manifest; any chunk object it left is the
// exact content-addressed bytes (no partial object); publications stored
// before the fill still restore while the store is full; retrying the same
// publication identity while full stays refused; after space is freed the
// same identity publishes and restores. Provider responses (status, error
// code), the collection outcome while full and the number of retries needed
// after freeing are logged on lines starting "SNP14 ".
const (
	envStorageFull          = "SHAPEBOX_TEST_S3_STORAGE_FULL"
	envStorageFullVacuumURL = "SHAPEBOX_TEST_S3_STORAGE_FULL_VACUUM_URL"
)

func storageFullContract(t *testing.T) contractEnv {
	t.Helper()
	if os.Getenv(envStorageFull) != "1" {
		t.Skip(envStorageFull + "=1 not set; storage-full contract not exercised (it fills the provider)")
	}
	if os.Getenv(envTLS) != "" {
		t.Fatal("storage-full contract refuses " + envTLS + ": it fills the provider")
	}
	env := contract(t)
	env.lockStorageFull(t)
	return env
}

// storageFullLockKey is taken with If-None-Match by both storage-full tests
// (this one and nodeclient's TestPublicationWorkerStorageFullOnRealS3). They
// fill the same provider, so they must never run at once: a multi-package
// `go test` runs package binaries in parallel. The second one fails here.
const storageFullLockKey = "snp14-storage-full.lock"

func (c contractEnv) lockStorageFull(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, e := c.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(c.bucket), Key: aws.String(storageFullLockKey), Body: strings.NewReader("1"), ContentLength: aws.Int64(1), IfNoneMatch: aws.String("*")}, storageFullRaw); e != nil {
		if strings.Contains(describeS3Error(e), "status=412") {
			t.Fatalf("storage-full lock %s is held: another storage-full test is filling this provider; run the two packages one after the other (or -p 1)", storageFullLockKey)
		}
		t.Fatalf("storage-full lock %s not written (%s): is the provider still full from an earlier run? Use a fresh server", storageFullLockKey, describeS3Error(e))
	}
	t.Cleanup(func() {
		c.raw.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: aws.String(c.bucket), Key: aws.String(storageFullLockKey)}, storageFullRaw)
	})
}

// describeS3Error names the HTTP status and S3 error code only.
func describeS3Error(err error) string {
	if err == nil {
		return "ok"
	}
	status, code := 0, ""
	var response *smithyhttp.ResponseError
	if errors.As(err, &response) {
		status = response.HTTPStatusCode()
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		code = api.ErrorCode()
	}
	if status == 0 && code == "" {
		return "transport: " + err.Error()
	}
	return fmt.Sprintf("status=%d code=%s", status, code)
}

func storageFullRaw(o *s3.Options) {
	o.RetryMaxAttempts = 1
	o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	return b
}

// fillResult records how the provider refused the filler writes.
type fillResult struct {
	objects int
	bytes   int64
	refusal map[int]string // tier size -> first refusal
}

// fillStore writes filler objects under the run prefix in shrinking tiers,
// each until its first refusal. The refused key is then checked for absence.
func (c contractEnv) fillStore(t *testing.T, ctx context.Context) fillResult {
	t.Helper()
	result := fillResult{refusal: map[int]string{}}
	tiers := []struct{ size, max int }{{4 << 20, 512}, {256 << 10, 512}, {16 << 10, 512}, {1 << 10, 1024}}
	for _, tier := range tiers {
		block := randomBytes(t, tier.size)
		for i := 0; i < tier.max; i++ {
			key := fmt.Sprintf("%sfill/%07d-%d", c.root, result.objects, tier.size)
			_, e := c.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(c.bucket), Key: aws.String(key), Body: bytes.NewReader(block), ContentLength: aws.Int64(int64(len(block)))}, storageFullRaw)
			if e != nil {
				head, headErr := c.raw.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(c.bucket), Key: aws.String(key)}, storageFullRaw)
				left := "absent"
				if headErr == nil {
					left = fmt.Sprintf("PRESENT size=%d", aws.ToInt64(head.ContentLength))
				} else if !strings.Contains(describeS3Error(headErr), "status=404") {
					left = "head " + describeS3Error(headErr)
				}
				result.refusal[tier.size] = describeS3Error(e) + "; refused key " + left
				t.Logf("SNP14 fill tier=%d refused after %d objects (%d bytes total): %s", tier.size, result.objects, result.bytes, result.refusal[tier.size])
				break
			}
			result.objects++
			result.bytes += int64(tier.size)
		}
		if _, ok := result.refusal[tier.size]; !ok {
			t.Logf("SNP14 fill tier=%d never refused within %d objects (%d bytes total)", tier.size, tier.max, result.bytes)
		}
	}
	if len(result.refusal) == 0 {
		t.Fatal("provider never refused a write; the data directory is not small enough for this contract")
	}
	return result
}

func (c contractEnv) freeFiller(t *testing.T, ctx context.Context) int {
	t.Helper()
	deleted := 0
	for {
		out, e := c.raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(c.bucket), Prefix: aws.String(c.root + "fill/")})
		if e != nil {
			t.Fatal("list filler", describeS3Error(e))
		}
		if len(out.Contents) == 0 {
			return deleted
		}
		for _, o := range out.Contents {
			if _, e := c.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(c.bucket), Key: o.Key}, storageFullRaw); e != nil {
				t.Fatal("delete filler", describeS3Error(e))
			}
			deleted++
		}
	}
}

func vacuumIfConfigured(t *testing.T) {
	t.Helper()
	url := os.Getenv(envStorageFullVacuumURL)
	if url == "" {
		return
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatal(envStorageFullVacuumURL + " must be a loopback http URL")
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	response, e := client.Get(url)
	if e != nil {
		t.Fatal("vacuum", e)
	}
	io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	t.Logf("SNP14 vacuum requested: HTTP %d", response.StatusCode)
}

type memoryDisk []byte

func (m memoryDisk) WriteAt(b []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(b)) > int64(len(m)) {
		return 0, io.ErrShortWrite
	}
	return copy(m[off:], b), nil
}

type fullFixture struct {
	spec       snapshotexport.SourceSpec
	id         string
	root, data []byte
}

func newFullFixture(t *testing.T, id string, root, data []byte) fullFixture {
	var snapshot [16]byte
	rand.Read(snapshot[:])
	return fullFixture{spec: contractSource(hex.EncodeToString(snapshot[:]), root, data), id: id, root: root, data: data}
}

func (f fullFixture) publish(ctx context.Context, engine *snapshotpublication.Engine) (string, error) {
	p, e := engine.Publish(ctx, f.spec, f.id, bytes.NewReader(f.root), bytes.NewReader(f.data))
	return p.ManifestSHA256, e
}

func (f fullFixture) restore(t *testing.T, ctx context.Context, engine *snapshotpublication.Engine, pin string) error {
	t.Helper()
	root, data := make(memoryDisk, len(f.root)), make(memoryDisk, len(f.data))
	if _, e := engine.RestorePinnedToScratch(ctx, f.spec, f.id, pin, root, data); e != nil {
		return e
	}
	if !bytes.Equal(root, f.root) || !bytes.Equal(data, f.data) {
		t.Fatal("restored bytes differ", f.id)
	}
	return nil
}

func errorClasses(e error) string {
	var classes []string
	for _, c := range []struct {
		name string
		err  error
	}{{"ErrStorageFull", ErrStorageFull}, {"ErrUnavailable", ErrUnavailable}, {"ErrNotFound", snapshotpublication.ErrNotFound}, {"ErrConflict", snapshotpublication.ErrConflict}, {"ErrInvalid", snapshotpublication.ErrInvalid}, {"ErrRetained", snapshotpublication.ErrRetained}, {"deadline", context.DeadlineExceeded}} {
		if errors.Is(e, c.err) {
			classes = append(classes, c.name)
		}
	}
	return strings.Join(classes, "+")
}

// checkChunksExactOrAbsent returns how many of the fixture's raw chunk objects
// exist; each present one must be the exact content-addressed bytes.
func (c contractEnv) checkChunksExactOrAbsent(t *testing.T, ctx context.Context, f fullFixture) (present, total int) {
	t.Helper()
	for _, disk := range [][]byte{f.root, f.data} {
		for off := 0; off < len(disk); off += int(snapshotexport.ChunkBytes) {
			end := min(off+int(snapshotexport.ChunkBytes), len(disk))
			sum := sha256.Sum256(disk[off:end])
			digest := hex.EncodeToString(sum[:])
			key := "projects/" + f.spec.ProjectID + "/chunks/raw/" + digest
			total++
			stream, e := c.store.Open(ctx, key)
			if errors.Is(e, snapshotpublication.ErrNotFound) {
				continue
			}
			if e != nil {
				t.Fatal("chunk readback", key, errorClasses(e))
			}
			got, e := io.ReadAll(stream)
			stream.Close()
			if e != nil || hex.EncodeToString(sha256Of(got)) != digest || len(got) != end-off {
				t.Fatal("PARTIAL or wrong chunk object left by refused publication", key, len(got), e)
			}
			present++
			uploads, e := c.raw.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(c.bucket), Prefix: aws.String(c.root + key)})
			if e == nil && len(uploads.Uploads) != 0 {
				t.Fatal("multipart upload left for", key)
			}
		}
	}
	return present, total
}

func sha256Of(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func TestContractStorageFullFailsClosedAndRecoversOnRealS3(t *testing.T) {
	env := storageFullContract(t)
	ctx := context.Background()
	engine, e := snapshotpublication.New(env.store)
	if e != nil {
		t.Fatal(e)
	}
	chunk := int(snapshotexport.ChunkBytes)
	// A (v1) and B (v2) are stored before the fill. C is new content that
	// cannot fit once full. D shares every chunk with A, so only its manifest
	// is new.
	a := newFullFixture(t, strings.Repeat("a", 32), randomBytes(t, 2*chunk), randomBytes(t, 64<<10))
	b := newFullFixture(t, strings.Repeat("b", 32), randomBytes(t, chunk), randomBytes(t, 32<<10))
	c := newFullFixture(t, strings.Repeat("c", 32), randomBytes(t, 2*chunk), randomBytes(t, 64<<10))
	d := newFullFixture(t, strings.Repeat("d", 32), a.root, a.data)

	pinA, e := a.publish(ctx, engine)
	if e != nil {
		t.Fatal("baseline publish A", e)
	}
	pubB, e := engine.PublishV2(ctx, b.spec, b.id, snapshotexport.EncoderProfileV2, bytes.NewReader(b.root), bytes.NewReader(b.data))
	if e != nil {
		t.Fatal("baseline publish B (v2)", e)
	}
	if _, e = engine.VerifyVersioned(ctx, b.spec, b.id, snapshotexport.VersionV2); e != nil {
		t.Fatal("baseline verify B", e)
	}
	t.Logf("SNP14 baseline: A v1 and B v2 published and verified")

	fill := env.fillStore(t, ctx)
	t.Logf("SNP14 filled: %d filler objects, %d bytes", fill.objects, fill.bytes)

	// 1. New content while full.
	start := time.Now()
	_, errC := c.publish(ctx, engine)
	if errC == nil {
		t.Fatal("publication of new content succeeded on a full store")
	}
	t.Logf("SNP14 publish C while full: %v classes=%s in %s", errC, errorClasses(errC), time.Since(start).Round(time.Millisecond))
	if _, e = engine.Lookup(ctx, c.spec, c.id); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("manifest for refused publication C:", errorClasses(e))
	}
	present, total := env.checkChunksExactOrAbsent(t, ctx, c)
	t.Logf("SNP14 publish C left %d of %d chunk objects (each exact), no manifest", present, total)

	// 2. Shared chunks, new manifest only (manifest-last under full).
	_, errD := d.publish(ctx, engine)
	pinD := ""
	if errD == nil {
		look, e := engine.Lookup(ctx, d.spec, d.id)
		if e != nil {
			t.Fatal(e)
		}
		pinD = look.ManifestSHA256
		t.Logf("SNP14 publish D (all chunks shared, manifest only) while full: SUCCEEDED (provider slack held the manifest)")
	} else {
		t.Logf("SNP14 publish D (all chunks shared, manifest only) while full: %v classes=%s", errD, errorClasses(errD))
		if _, e = engine.Lookup(ctx, d.spec, d.id); !errors.Is(e, snapshotpublication.ErrNotFound) {
			t.Fatal("manifest for refused publication D:", errorClasses(e))
		}
	}

	// 3. Restore of earlier publications while full.
	if e = a.restore(t, ctx, engine, pinA); e != nil {
		t.Fatal("restore A while full:", errorClasses(e), e)
	}
	if _, e = engine.RestoreVersionedPinnedToScratch(ctx, b.spec, b.id, snapshotexport.VersionV2, pubB.ManifestSHA256, make(memoryDisk, len(b.root)), make(memoryDisk, len(b.data))); e != nil {
		t.Fatal("restore B while full:", errorClasses(e), e)
	}
	t.Logf("SNP14 restore while full: A (v1) and B (v2) restored byte-exact")

	// 4. Retrying the same identity while full stays refused and unpublished.
	if _, e = c.publish(ctx, engine); e == nil {
		t.Fatal("retry of C succeeded while still full")
	} else if _, look := engine.Lookup(ctx, c.spec, c.id); !errors.Is(look, snapshotpublication.ErrNotFound) {
		t.Fatal("manifest after retry while full")
	} else {
		t.Logf("SNP14 retry C while full: refused again, classes=%s", errorClasses(e))
	}

	// 4b. SNP-57: E's root is A's two stored root chunks plus one new chunk,
	// so publishing E is refused only after two stored chunks. One retry pass
	// must not upload the stored chunks again; it still reads them back.
	fixE := newFullFixture(t, strings.Repeat("e", 32), append(bytes.Clone(a.root), randomBytes(t, chunk)...), a.data)
	if _, err := fixE.publish(ctx, engine); err == nil {
		t.Fatal("publication E with a new chunk succeeded while full")
	}
	up, down, uncount := countTraffic(env.store)
	_, errE := fixE.publish(ctx, engine)
	upE, downE := up.Load(), down.Load()
	uncount()
	if errE == nil {
		t.Fatal("retry of E succeeded while full")
	}
	if _, look := engine.Lookup(ctx, fixE.spec, fixE.id); !errors.Is(look, snapshotpublication.ErrNotFound) {
		t.Fatal("manifest for refused publication E:", errorClasses(look))
	}
	t.Logf("SNP57 retry E while full (2 stored chunks, then a new one): client wrote %d bytes, read %d bytes (one chunk is %d), classes=%s", upE, downE, chunk, errorClasses(errE))
	if upE > int64(chunk)+1<<20 {
		t.Errorf("retry of E uploaded %d bytes: more than the one new chunk, so the stored chunks were sent again", upE)
	}

	// 5. Product collection while full (target A; B and D protect).
	protectors := []snapshotpublication.ManifestRef{{ID: b.id, Version: snapshotexport.VersionV2, Source: b.spec, ManifestSHA256: pubB.ManifestSHA256}}
	if pinD != "" {
		protectors = append(protectors, snapshotpublication.ManifestRef{ID: d.id, Version: snapshotexport.Version, Source: d.spec, ManifestSHA256: pinD})
	}
	report, errCollect := engine.Collect(ctx, env.store, snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: a.id, Version: snapshotexport.Version, Source: a.spec, ManifestSHA256: pinA}, Protectors: protectors})
	t.Logf("SNP14 collect A while full: err=%v classes=%s deleted=%d retained_shared=%d manifest_deleted=%v", errCollect, errorClasses(errCollect), report.DeletedChunks, report.RetainedSharedChunks, report.ManifestDeleted)
	collectedA := errCollect == nil
	if !collectedA {
		if _, e = engine.Lookup(ctx, a.spec, a.id); e == nil {
			if e = a.restore(t, ctx, engine, pinA); e != nil {
				t.Fatal("A manifest kept after failed collection but no longer restores:", errorClasses(e))
			}
			t.Logf("SNP14 collect A failed while full; A still restores")
		} else {
			t.Logf("SNP14 collect A failed while full; A manifest lookup: %s", errorClasses(e))
		}
	}
	if pinD != "" {
		if e = d.restore(t, ctx, engine, pinD); e != nil {
			t.Fatal("protector D no longer restores after collection while full:", errorClasses(e))
		}
	}
	if collectedA {
		// Space freed by the product's own collection: does C now fit?
		if _, e = c.publish(ctx, engine); e == nil {
			t.Logf("SNP14 publish C after collecting A while full: SUCCEEDED (collection freed capacity)")
		} else {
			t.Logf("SNP14 publish C after collecting A while full: still refused, classes=%s", errorClasses(e))
		}
	}

	// 6. Free the filler and retry the same identities. Providers may reclaim
	// deleted space lazily (MinIO trash, SeaweedFS vacuum), so the retry is
	// bounded at 10 minutes and the delay is logged.
	deleted := env.freeFiller(t, ctx)
	vacuumIfConfigured(t)
	t.Logf("SNP14 freed %d filler objects", deleted)
	freedAt := time.Now()
	// retryAfterFree republishes one identity until the provider has reclaimed
	// enough space, at most 10 minutes after the filler deletes returned.
	retryAfterFree := func(f fullFixture, name string) string {
		t.Helper()
		for attempts := 1; ; attempts++ {
			pin, e := f.publish(ctx, engine)
			if e == nil {
				t.Logf("SNP14 publish %s after freeing: succeeded on attempt %d, %s after the filler deletes returned", name, attempts, time.Since(freedAt).Round(time.Second))
				return pin
			}
			if time.Since(freedAt) > 10*time.Minute {
				t.Fatalf("%s did not publish within 10 minutes after freeing space (%d attempts): %v", name, attempts, e)
			}
			t.Logf("SNP14 retry %s after freeing, attempt %d: classes=%s", name, attempts, errorClasses(e))
			time.Sleep(5 * time.Second)
			// SeaweedFS applies filer chunk deletes asynchronously, so a vacuum
			// issued right after the deletes can find no garbage yet; repeat it.
			vacuumIfConfigured(t)
		}
	}
	pinC := retryAfterFree(c, "C")
	if e = c.restore(t, ctx, engine, pinC); e != nil {
		t.Fatal("restore C after recovery", e)
	}
	if errD != nil {
		pinD = retryAfterFree(d, "D")
		if e = d.restore(t, ctx, engine, pinD); e != nil {
			t.Fatal("restore D after recovery", e)
		}
	}
	if !collectedA {
		final := []snapshotpublication.ManifestRef{protectors[0], {ID: d.id, Version: snapshotexport.Version, Source: d.spec, ManifestSHA256: pinD}}
		if _, e = engine.Collect(ctx, env.store, snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: a.id, Version: snapshotexport.Version, Source: a.spec, ManifestSHA256: pinA}, Protectors: final}); e != nil {
			t.Fatal("collect A after recovery", e)
		}
	}
	if e = d.restore(t, ctx, engine, pinD); e != nil {
		t.Fatal("D after collecting A", e)
	}
	t.Logf("SNP14 recovered: C and D published and restored; A collected; B intact")
}
