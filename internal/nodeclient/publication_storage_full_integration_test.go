//go:build integration

package nodeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// SNP-14, node half: the publication worker against a real S3-compatible
// store that is full. Opt-in like the snapshotstore storage-full contract
// (SHAPEBOX_TEST_S3_STORAGE_FULL=1 plus the loopback contract variables;
// optional SHAPEBOX_TEST_S3_STORAGE_FULL_VACUUM_URL). It fills the
// provider, so it must only run against a disposable server on a small tmpfs.
//
// While full: every worker pass fails, the CP is never told the publication
// completed, the journal keeps the intent without a result, the helper's
// export stays prepared (its hold is not released) and no manifest exists.
// After freeing space the same identity resumes and completes exactly once.
func TestPublicationWorkerStorageFullOnRealS3(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_S3_STORAGE_FULL") != "1" {
		t.Skip("SHAPEBOX_TEST_S3_STORAGE_FULL=1 not set (it fills the provider)")
	}
	endpoint, bucket := os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT"), os.Getenv("SHAPEBOX_TEST_S3_BUCKET")
	access, secret := os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY_ID"), os.Getenv("SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY")
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") || bucket == "" || access == "" || secret == "" || os.Getenv("SHAPEBOX_TEST_S3_TLS") != "" {
		t.Fatal("storage-full node test needs the loopback contract variables and refuses TLS mode")
	}
	creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret, Source: "snp14-test"}, nil
	})
	raw := s3.New(s3.Options{Region: "us-east-1", Credentials: creds, BaseEndpoint: aws.String(endpoint), UsePathStyle: true, RetryMaxAttempts: 1, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired})
	ctx := context.Background()
	if _, e := raw.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); e != nil {
		if _, e = raw.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); e != nil {
			t.Fatal("create bucket", e)
		}
	}
	// Exclusive with snapshotstore's storage-full contract test, which fills
	// the same provider (same lock key); a multi-package go test runs both
	// binaries in parallel. Released after the purge below (cleanups run LIFO).
	const lockKey = "snp14-storage-full.lock"
	if _, e := raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(lockKey), Body: strings.NewReader("1"), ContentLength: aws.Int64(1), IfNoneMatch: aws.String("*")}); e != nil {
		var response *smithyhttp.ResponseError
		if errors.As(e, &response) && response.HTTPStatusCode() == http.StatusPreconditionFailed {
			t.Fatalf("storage-full lock %s is held: another storage-full test is filling this provider; run the two packages one after the other (or -p 1)", lockKey)
		}
		t.Fatalf("storage-full lock %s not written (%v): is the provider still full from an earlier run? Use a fresh server", lockKey, e)
	}
	t.Cleanup(func() {
		raw.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(lockKey)})
	})
	var run [8]byte
	rand.Read(run[:])
	prefix := "snp14-node-" + hex.EncodeToString(run[:])
	store, e := snapshotstore.New(snapshotstore.Config{Bucket: bucket, Prefix: prefix, Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}, creds)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(store.Close)
	purge := func() {
		for {
			out, e := raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String(prefix + "/")})
			if e != nil || len(out.Contents) == 0 {
				return
			}
			for _, o := range out.Contents {
				raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: o.Key})
			}
		}
	}
	t.Cleanup(purge)

	// Source: two distinct incompressible 8 MiB chunks and a small data disk.
	rootBytes, dataBytes := make([]byte, 2*snapshotexport.ChunkBytes), make([]byte, 64<<10)
	rand.Read(rootBytes)
	rand.Read(dataBytes)
	command := nodePublicationCommand()
	command.Source.Root = snapshotexport.DiskSpec{Bytes: int64(len(rootBytes)), SHA256: publicationHash(rootBytes)}
	command.Source.Data = snapshotexport.DiskSpec{Bytes: int64(len(dataBytes)), SHA256: publicationHash(dataBytes)}
	command.RemoteMiB = (command.Source.Root.Bytes + command.Source.Data.Bytes + (1 << 20) - 1) >> 20
	if !command.Valid() {
		t.Fatal("fixture command invalid")
	}

	// Fill the provider in shrinking tiers until each refuses.
	filled := 0
	for _, tier := range []struct{ size, max int }{{4 << 20, 512}, {256 << 10, 512}, {16 << 10, 512}, {1 << 10, 1024}} {
		block := make([]byte, tier.size)
		rand.Read(block)
		for i := 0; i < tier.max; i++ {
			key := fmt.Sprintf("%s/fill/%07d", prefix, filled)
			if _, e := raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), Body: bytes.NewReader(block), ContentLength: aws.Int64(int64(tier.size))}); e != nil {
				t.Logf("SNP14 node fill tier=%d refused after %d objects", tier.size, filled)
				break
			}
			filled++
		}
	}

	signerKey, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(signerKey)
	if e != nil {
		t.Fatal(e)
	}
	var completeCalls, beginCalls, releaseCalls, reads atomic.Int32
	var mu sync.Mutex
	var helper *hostruntime.ExportStatus
	var completion *machines.PublicationCompletion
	manifestKey := "projects/" + command.ProjectID + "/publications/" + command.PublicationID + "/manifest-v1.json"
	manifestPresent := func() bool {
		stream, e := store.Open(ctx, manifestKey)
		if e == nil {
			stream.Close()
			return true
		}
		return false
	}
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publications/collection-next":
			json.NewEncoder(w).Encode(map[string]any{"collection_page": nil})
		case "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/publications/authorize":
			var in struct {
				Scope string `json:"scope"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			hash := command.SHA256()
			if in.Scope == executiongrant.SnapshotExportReleaseScope {
				mu.Lock()
				if completion == nil {
					mu.Unlock()
					t.Error("release before completion")
					http.Error(w, "bad", 400)
					return
				}
				hash = completion.Decision.SHA256()
				mu.Unlock()
			}
			grant, e := signer.SignSnapshotExport(in.Scope, hash, command.NodeID, command.NodeGenerationSHA256, command.OperationID, time.Now().UTC())
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(machines.PublicationAuthorization{Grant: grant})
		case "/v1/nodes/publications/complete":
			completeCalls.Add(1)
			if !manifestPresent() {
				t.Error("completion reported without a stored manifest")
			}
			var in machines.PublicationResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.Valid() {
				http.Error(w, "bad", 400)
				return
			}
			mu.Lock()
			if completion == nil {
				completion = &machines.PublicationCompletion{PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), State: "verified", Decision: hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "verified", ManifestSHA256: in.ManifestSHA256}, CompletedAt: time.Now().UTC()}
			}
			reply := *completion
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"completion": reply, "replayed": false})
		case "/v1/nodes/publications/released":
			mu.Lock()
			completion.State = "released"
			now := time.Now().UTC()
			completion.ReleasedAt = &now
			reply := *completion
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"completion": reply, "replayed": false})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/test-helper"
	c.mu.Unlock()
	if e = c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
		return store, func() {}, nil
	}); e != nil {
		t.Fatal(e)
	}
	if e = c.SetPublicationRuntime(PublicationRuntime{
		Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if helper == nil {
				return hostruntime.ExportStatus{}, false, nil
			}
			return *helper, true, nil
		},
		Begin: func(_ context.Context, _ string, c hostruntime.ExportCommand, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
			beginCalls.Add(1)
			mu.Lock()
			defer mu.Unlock()
			status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "prepared"}
			helper = &status
			return status, nil
		},
		Reader: func(ctx context.Context, _ string, _ hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
			if role == "root" {
				return publicationTestReader{ctx, rootBytes, refresh, &reads}, nil
			}
			return publicationTestReader{ctx, dataBytes, refresh, &reads}, nil
		},
		Release: func(_ context.Context, _ string, c hostruntime.ExportCommand, d hostruntime.ExportDecision, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
			releaseCalls.Add(1)
			mu.Lock()
			defer mu.Unlock()
			status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
			helper = &status
			return status, nil
		},
	}); e != nil {
		t.Fatal(e)
	}

	for pass := 0; pass < 3; pass++ {
		before := reads.Load()
		start := time.Now()
		e = c.ReconcilePublications(context.Background())
		if e == nil {
			t.Fatal("publication succeeded on a full store", pass)
		}
		t.Logf("SNP14 node pass %d while full: %q after %s, source reads this pass=%d", pass, e.Error(), time.Since(start).Round(time.Millisecond), reads.Load()-before)
		// SNP-57: after the first failure the byte retry waits out its backoff.
		if pass > 0 && (!errors.Is(e, errPublicationPublishDeferred) || reads.Load() != before) {
			t.Fatal("byte retry not deferred after a failure", pass, e)
		}
		if completeCalls.Load() != 0 || manifestPresent() {
			t.Fatal("durability reported while full", pass)
		}
		saved, e := readFileState(filepath.Join(dir, "publications", command.PublicationID+".json"))
		var state publicationState
		if e != nil || json.Unmarshal(saved, &state) != nil || !state.Intent || state.Result != nil || state.Completion != nil {
			t.Fatal("journal must retain intent without a result while full", pass, e)
		}
		mu.Lock()
		held := helper != nil && helper.State == "prepared"
		mu.Unlock()
		if !held || releaseCalls.Load() != 0 {
			t.Fatal("helper export hold not retained while full", pass)
		}
	}
	t.Logf("SNP14 node while full: 3 passes refused; intent journaled without result; helper export prepared (hold kept); CP complete calls=0; manifest absent")

	// Free the filler and resume the same identity.
	for {
		out, e := raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String(prefix + "/fill/")})
		if e != nil {
			t.Fatal("list filler", e)
		}
		if len(out.Contents) == 0 {
			break
		}
		for _, o := range out.Contents {
			if _, e := raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: o.Key}); e != nil {
				t.Fatal("delete filler", e)
			}
		}
	}
	vacuum := func() {
		if url := os.Getenv("SHAPEBOX_TEST_S3_STORAGE_FULL_VACUUM_URL"); strings.HasPrefix(url, "http://127.0.0.1:") {
			if response, e := (&http.Client{Timeout: 2 * time.Minute}).Get(url); e == nil {
				io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
				response.Body.Close()
				t.Logf("SNP14 node vacuum requested: HTTP %d", response.StatusCode)
			}
		}
	}
	vacuum()
	attempts := 0
	freedAt := time.Now()
	deadline := freedAt.Add(10 * time.Minute)
	for {
		attempts++
		if e = c.ReconcilePublications(context.Background()); e == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(2 * time.Second) // the worker's own poll interval
		if attempts%5 == 0 {
			vacuum() // SeaweedFS applies filer chunk deletes asynchronously
		}
	}
	if e != nil {
		t.Fatal("resume after freeing space", e)
	}
	if e = c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal("idle pass after completion", e)
	}
	records, e := c.readPublications(context.Background())
	if e != nil || records[command.PublicationID].Released == nil {
		t.Fatal("terminal journal after recovery", e)
	}
	if completeCalls.Load() != 1 || beginCalls.Load() != 1 || releaseCalls.Load() != 1 || !manifestPresent() {
		t.Fatalf("resume identity: complete=%d begin=%d release=%d", completeCalls.Load(), beginCalls.Load(), releaseCalls.Load())
	}
	sum := sha256.Sum256(rootBytes[:snapshotexport.ChunkBytes])
	if stream, e := store.Open(ctx, "projects/"+command.ProjectID+"/chunks/raw/"+hex.EncodeToString(sum[:])); e != nil {
		t.Fatal("chunk after recovery", e)
	} else {
		stream.Close()
	}
	t.Logf("SNP14 node recovered after freeing: completed on worker attempt %d, %s after the filler deletes returned; begin=1 complete=1 release=1", attempts, time.Since(freedAt).Round(time.Second))
}
