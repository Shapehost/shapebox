//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

// keyTrace forwards to the real S3 store and records every key the engine
// passes, so the test proves no call was made under the other project.
type keyTrace struct {
	store *Store
	mu    sync.Mutex
	keys  []string
	puts  []error // outcome of every PutIfAbsent since the last take
}

func (k *keyTrace) note(key string) { k.mu.Lock(); k.keys = append(k.keys, key); k.mu.Unlock() }
func (k *keyTrace) take() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := k.keys
	k.keys, k.puts = nil, nil
	return out
}
func (k *keyTrace) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	k.note(key)
	e := k.store.PutIfAbsent(ctx, key, body, size)
	k.mu.Lock()
	k.puts = append(k.puts, e)
	k.mu.Unlock()
	return e
}
func (k *keyTrace) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	k.note(key)
	return k.store.Open(ctx, key)
}
func (k *keyTrace) Delete(ctx context.Context, key string) error {
	k.note(key)
	return k.store.Delete(ctx, key)
}
func (k *keyTrace) List(ctx context.Context, prefix, after string, limit int) ([]string, bool, error) {
	k.note(prefix)
	return k.store.List(ctx, prefix, after, limit)
}

func crossContractSource(project string, root, data []byte) snapshotexport.SourceSpec {
	s := contractSource(strings.Repeat("1", 32), root, data)
	s.ProjectID = project
	return s
}

// sizes lists object sizes under one project, keyed by the key below it.
func (c contractEnv) sizes(t *testing.T, project string) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	prefix := c.root + "projects/" + project + "/"
	input := &s3.ListObjectsV2Input{Bucket: aws.String(c.bucket), Prefix: aws.String(prefix)}
	for {
		page, e := c.raw.ListObjectsV2(context.Background(), input)
		if e != nil {
			t.Fatal(e)
		}
		for _, o := range page.Contents {
			out[strings.TrimPrefix(aws.ToString(o.Key), prefix)] = aws.ToInt64(o.Size)
		}
		if !aws.ToBool(page.IsTruncated) {
			return out
		}
		input.ContinuationToken = page.NextContinuationToken
	}
}

// SEC-11 on a real S3-compatible store: project B naming project A's
// publications, copying A's manifests, or collecting its own identical content
// never reads, learns about or removes a project A object.
func TestContractCrossProjectObjectsIsolatedOnRealS3(t *testing.T) {
	env := contract(t)
	ctx := context.Background()
	trace := &keyTrace{store: env.store}
	engine, e := snapshotpublication.New(trace)
	if e != nil {
		t.Fatal(e)
	}
	const a, b = "tenant-a", "tenant-b"
	root := bytes.Repeat([]byte("sec-11-compressible"), 1<<16) // gzip chunk in v2
	data := make([]byte, 1<<16)
	for i := range data {
		data[i] = byte(i*131 + 7) // raw chunk in v2
	}
	sa, sb := crossContractSource(a, root, data), crossContractSource(b, root, data)
	id1, id2, id3, id4 := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	a1, e := engine.Publish(ctx, sa, id1, bytes.NewReader(root), bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	a2, e := engine.PublishV2(ctx, sa, id2, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	aBefore := env.sizes(t, a)
	foreign := func(step string) {
		t.Helper()
		for _, k := range trace.take() {
			if strings.HasPrefix(k, "projects/"+a+"/") {
				t.Fatalf("%s: project B touched %s", step, k)
			}
		}
	}
	trace.take()

	// 1. B names A's publication IDs and pins on every read path.
	if _, e = engine.Verify(ctx, sb, id1); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("v1 verify", e)
	}
	if _, e = engine.VerifyVersioned(ctx, sb, id2, snapshotexport.VersionV2); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("v2 verify", e)
	}
	if _, e = engine.RestoreVersionedPinnedToScratch(ctx, sb, id2, snapshotexport.VersionV2, a2.ManifestSHA256, discardAt{}, discardAt{}); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("v2 pinned restore", e)
	}
	if _, e = engine.RestorePinnedToScratch(ctx, sb, id1, a1.ManifestSHA256, discardAt{}, discardAt{}); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("v1 pinned restore", e)
	}
	foreign("read A ids")

	// 2. A bucket writer copies A's manifests under B: refused as conflicts
	// without reading any chunk.
	for _, id := range []string{id1, id2} {
		raw, e := env.raw.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(env.bucket), Key: aws.String(env.root + "projects/" + a + "/publications/" + id + "/manifest-v1.json")})
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(raw.Body)
		raw.Body.Close()
		if _, e = env.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(env.bucket), Key: aws.String(env.root + "projects/" + b + "/publications/" + id + "/manifest-v1.json"), Body: bytes.NewReader(body)}); e != nil {
			t.Fatal(e)
		}
	}
	trace.take()
	if _, e = engine.Verify(ctx, sb, id1); !errors.Is(e, snapshotpublication.ErrConflict) {
		t.Fatal("copied v1 manifest", e)
	}
	if _, e = engine.VerifyVersioned(ctx, sb, id2, snapshotexport.VersionV2); !errors.Is(e, snapshotpublication.ErrConflict) {
		t.Fatal("copied v2 manifest", e)
	}
	foreign("copied manifests")
	for _, id := range []string{id1, id2} {
		if e = env.store.Delete(ctx, "projects/"+b+"/publications/"+id+"/manifest-v1.json"); e != nil {
			t.Fatal(e)
		}
	}

	// 3. B publishes identical content: stored again under B with identical
	// sizes, so neither result nor object size reveals A's chunks.
	trace.take()
	b1, e := engine.Publish(ctx, sb, id3, bytes.NewReader(root), bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	b2, e := engine.PublishV2(ctx, sb, id4, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	// Every conditional PUT created a new object: no precondition answer
	// (412 or 409) on the real provider reflects that A holds the bytes.
	trace.mu.Lock()
	puts := trace.puts
	trace.mu.Unlock()
	if len(puts) == 0 {
		t.Fatal("publish B made no PUT")
	}
	for i, pe := range puts {
		if pe != nil {
			t.Fatalf("publish B PUT %d answered %v; a fresh project must create every object", i, pe)
		}
	}
	foreign("publish B")
	bSizes := env.sizes(t, b)
	for k, n := range aBefore {
		if strings.HasPrefix(k, "chunks/") && bSizes[k] != n {
			t.Fatalf("chunk %s not stored once per project: A %d, B %d", k, n, bSizes[k])
		}
	}

	// 4. B collects (pinned) and sweeps its own identical publications.
	refs := []snapshotpublication.ManifestRef{{ID: id3, Version: 1, Source: sb, ManifestSHA256: b1.ManifestSHA256}, {ID: id4, Version: 2, Source: sb, ManifestSHA256: b2.ManifestSHA256}}
	if _, e = engine.Collect(ctx, trace, snapshotpublication.CollectionPlan{Target: refs[0], Protectors: refs[1:]}); e != nil {
		t.Fatal("collect B v1", e)
	}
	sweep := refs[1]
	sweep.ManifestSHA256 = ""
	if _, e = engine.Collect(ctx, trace, snapshotpublication.CollectionPlan{Target: sweep, Sweep: true}); e != nil {
		t.Fatal("sweep B v2", e)
	}
	foreign("collect B")
	if left := env.sizes(t, b); len(left) != 0 {
		t.Fatal("project B not collected", left)
	}
	aAfter := env.sizes(t, a)
	if len(aAfter) != len(aBefore) {
		t.Fatal("project A objects changed", aBefore, aAfter)
	}
	for k, n := range aBefore {
		if aAfter[k] != n {
			t.Fatal("project A object changed", k)
		}
	}
	if _, e = engine.RestorePinnedToScratch(ctx, sa, id1, a1.ManifestSHA256, discardAt{}, discardAt{}); e != nil {
		t.Fatal("A v1 damaged", e)
	}
	if _, e = engine.RestoreVersionedPinnedToScratch(ctx, sa, id2, snapshotexport.VersionV2, a2.ManifestSHA256, discardAt{}, discardAt{}); e != nil {
		t.Fatal("A v2 damaged", e)
	}
}

type discardAt struct{}

func (discardAt) WriteAt(b []byte, _ int64) (int, error) { return len(b), nil }
