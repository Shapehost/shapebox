package checkpointpublication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// A fresh handle per attempt. Only the immutable object map survives a cut.
type publicationCut struct {
	fixtureStore
	key, stage string
	opens      []string
	closed     bool
}

func (b *publicationCut) PutIfAbsent(ctx context.Context, key string, body io.Reader, n int64) error {
	if key == b.key && b.stage == "before-put" {
		b.puts = append(b.puts, key)
		return io.ErrShortWrite
	}
	return b.fixtureStore.PutIfAbsent(ctx, key, body, n)
}

func (b *publicationCut) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	b.opens = append(b.opens, key)
	if key != b.key {
		return b.fixtureStore.Open(ctx, key)
	}
	switch b.stage {
	case "open":
		return nil, io.ErrClosedPipe
	case "wrapped-conflict":
		return nil, fmt.Errorf("readback: %w", snapshotpublication.ErrConflict)
	case "read", "close":
		data, ok := b.objects[key]
		if !ok {
			return nil, snapshotpublication.ErrNotFound
		}
		return &cutReadback{Reader: bytes.NewReader(data), cut: b}, nil
	}
	return b.fixtureStore.Open(ctx, key)
}

type cutReadback struct {
	*bytes.Reader
	cut *publicationCut
}

func (r *cutReadback) Read(p []byte) (int, error) {
	if r.cut.stage == "read" {
		n, _ := r.Reader.Read(p[:min(len(p), 1)])
		return n, io.ErrUnexpectedEOF
	}
	return r.Reader.Read(p)
}

func (r *cutReadback) Close() error {
	r.cut.closed = true
	if r.cut.stage == "close" {
		return io.ErrClosedPipe
	}
	return nil
}

// An ambiguous PUT cannot hide a separate readback failure. In particular
// a wrapped conflict is still a conflict and cannot be treated as absence.
func TestPublicationReadbackAfterLostAck(t *testing.T) {
	for _, tc := range []struct {
		stage string
		want  error
	}{
		{"open", io.ErrClosedPipe}, {"wrapped-conflict", snapshotpublication.ErrConflict}, {"close", io.ErrClosedPipe},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			b := &publicationCut{fixtureStore: fixtureStore{loseAck: true}, key: "object", stage: tc.stage}
			err := publishObject(t.Context(), b, b.key, []byte("expected"))
			if !errors.Is(err, tc.want) || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("expected readback error %v after ambiguous write, got %v", tc.want, err)
			}
		})
	}
}

// §2.6. Walk a single interrupted publication forward one boundary at a
// time. Each new attempt must verify the whole persisted prefix before
// reaching the next cut. Even a complete DCM on disk cannot issue a pin
// when its readback failed.
func TestPublicationCrashAndRestart(t *testing.T) {
	e, in := publicationFixture()
	ctx := t.Context()
	complete := new(fixtureStore)
	want, err := PublishCheckpoint(ctx, complete, e, in)
	if err != nil || len(complete.puts) != 7 || len(complete.objects) != 7 {
		t.Fatal("baseline", err)
	}
	keys := complete.puts
	dcm := keys[6]
	if want != sumBytes(complete.objects[dcm]) {
		t.Fatal("baseline pin")
	}
	if _, err := DecodeManifest(complete.objects[dcm], want, e); err != nil {
		t.Fatal("baseline durable manifest", err)
	}
	labels := []string{"root/0-", "data/0-", "memory/0-", "memory/1-", "state/0-", "local-manifest.json", "durable-v1.json"}
	stored := map[string][]byte{}
	checkPrefix := func(t *testing.T, n int) {
		t.Helper()
		if len(stored) != n {
			t.Fatalf("persisted %d objects, want %d", len(stored), n)
		}
		for _, key := range keys[:n] {
			if !bytes.Equal(stored[key], complete.objects[key]) {
				t.Fatalf("missing or changed staged object %q", key)
			}
		}
	}
	for j, key := range keys {
		if !strings.Contains(key, "/"+labels[j]) {
			t.Fatalf("unexpected object order at %d: %s", j, key)
		}
		for _, cut := range []struct {
			stage string
			want  error
		}{
			{"before-put", io.ErrShortWrite}, {"open", io.ErrClosedPipe}, {"read", io.ErrUnexpectedEOF}, {"close", io.ErrClosedPipe},
		} {
			stage := cut.stage
			if !t.Run(labels[j]+"/"+stage, func(t *testing.T) {
				// The open cut follows an acknowledged insert. The read
				// and close cuts revisit that same immutable object.
				b := &publicationCut{fixtureStore: fixtureStore{objects: maps.Clone(stored)}, key: key, stage: stage}
				e, in := publicationFixture()
				pin, err := PublishCheckpoint(t.Context(), b, e, in)
				if !errors.Is(err, cut.want) || pin != "" {
					t.Fatalf("unverified publication returned %q, error %v", pin, err)
				}
				if !slices.Equal(b.puts, keys[:j+1]) || !slices.Equal(b.opens, keys[:j+1]) {
					t.Fatal("did not stop after verifying the expected prefix", b.puts, b.opens)
				}
				if (stage == "read" || stage == "close") && !b.closed {
					t.Fatal("readback not closed")
				}
				stored = b.objects
				n := j + 1
				if stage == "before-put" {
					n = j
				}
				checkPrefix(t, n)
			}) {
				return
			}
		}
	}
	// The only successful return follows a fresh read of every object.
	retry := &publicationCut{fixtureStore: fixtureStore{objects: maps.Clone(stored)}}
	got, err := PublishCheckpoint(ctx, retry, e, in)
	if err != nil || got != want || !slices.Equal(retry.opens, keys) {
		t.Fatal("exact restart", got, err)
	}
	stored = retry.objects
	checkPrefix(t, len(keys))
	// A different canonical DCM at the same key can never be a replay.
	e.AcknowledgementID = strings.Repeat("4", 32)
	conflict := &fixtureStore{objects: maps.Clone(stored)}
	got, err = PublishCheckpoint(ctx, conflict, e, in)
	if got != "" || !errors.Is(err, snapshotpublication.ErrConflict) || !slices.Equal(conflict.puts, keys) {
		t.Fatal("different DCM accepted or wrong refusal", got, err)
	}
	stored = conflict.objects
	checkPrefix(t, len(keys))
}
