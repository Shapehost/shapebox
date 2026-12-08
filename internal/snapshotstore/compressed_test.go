package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func gzipKey(stored []byte) string { return "projects/project-a/chunks/gzip/" + hash(stored) }
func TestGzipSDKStoredDigestConditionalPutAndReadback(t *testing.T) {
	s, f := newFixture(t)
	ctx := context.Background()
	// The transport treats encoded bytes as opaque; codec verification belongs to
	// the engine. It must checksum the stored representation, not decoded content.
	stored := []byte{0x1f, 0x8b, 8, 0, 1, 2, 3, 4}
	k := gzipKey(stored)
	if e := s.PutIfAbsent(ctx, k, bytes.NewReader(stored), int64(len(stored))); e != nil {
		t.Fatal(e)
	}
	if e := s.PutIfAbsent(ctx, k, bytes.NewReader(stored), int64(len(stored))); !errors.Is(e, snapshotpublication.ErrConflict) {
		t.Fatal(e)
	}
	r, e := s.Open(ctx, k)
	if e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(r)
	closeErr := r.Close()
	if e != nil || closeErr != nil || !bytes.Equal(got, stored) {
		t.Fatal(e, closeErr)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.puts != 2 || f.gets != 1 || len(f.objects) != 1 || len(f.badHeaders) != 0 {
		t.Fatal("invalid stored-object request", f.badHeaders)
	}
}
func TestGzipInvalidKeysSizesAndDigestsNeverReachSDK(t *testing.T) {
	s, f := newFixture(t)
	ctx := context.Background()
	b := []byte("stored bytes")
	digest := hash(b)
	for _, k := range []string{"projects/project-a/chunks/gzip/" + strings.ToUpper(digest), "projects/project-a/chunks/gzip/" + digest + "/extra", "projects/project-a/chunks/gzip/../" + digest, "projects/project-a/chunks/gzip2/" + digest, "projects/project-a/chunks/gzip%2f" + digest, "projects/project-a/chunks/zstd/" + digest, "projects/project-a/publications/" + strings.Repeat("1", 32) + "/manifest-v2.json"} {
		if e := s.PutIfAbsent(ctx, k, bytes.NewReader(b), int64(len(b))); !errors.Is(e, ErrInvalid) {
			t.Fatal(k, e)
		}
		if _, e := s.Open(ctx, k); !errors.Is(e, ErrInvalid) {
			t.Fatal(k, e)
		}
	}
	for _, n := range []int64{0, int64(len(b)) + 1, snapshotexport.ChunkBytes + 1} {
		if e := s.PutIfAbsent(ctx, gzipKey(b), bytes.NewReader(b), n); !errors.Is(e, ErrInvalid) {
			t.Fatal(n, e)
		}
	}
	if e := s.PutIfAbsent(ctx, gzipKey([]byte("decoded bytes")), bytes.NewReader(b), int64(len(b))); !errors.Is(e, ErrInvalid) {
		t.Fatal("wrong stored hash accepted", e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.puts != 0 || f.gets != 0 {
		t.Fatal("invalid requests reached SDK")
	}
}
func TestGzipOpenUsesSameEightMiBBoundAndCloses(t *testing.T) {
	for _, size := range []*int64{nil, aws.Int64(0), aws.Int64(snapshotexport.ChunkBytes + 1)} {
		body := &trackedBody{Reader: strings.NewReader("x")}
		s := &Store{api: &fakeAPI{body: body, size: size}}
		if _, e := s.Open(context.Background(), gzipKey([]byte("x"))); !errors.Is(e, ErrUnavailable) || !body.closed {
			t.Fatal(e, body.closed)
		}
	}
	for _, codec := range []string{"raw", "gzip"} {
		limit, d, e := objectLimit("projects/project-a/chunks/" + codec + "/" + hash([]byte("x")))
		if e != nil || limit != snapshotexport.ChunkBytes || d != hash([]byte("x")) {
			t.Fatal(codec, limit, d, e)
		}
	}
}
