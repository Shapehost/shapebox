package checkpointpublication

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// SyntheticProtectedChunk supplies the same generated input to the offline
// size check and the integration-tagged transport refusal test.
func SyntheticProtectedChunk(t *testing.T, size int64) (string, []byte) {
	t.Helper()
	e, in := publicationFixture()
	raw := make([]byte, size)
	if n, err := in.Memory.ReadAt(raw, 0); err != nil || n != len(raw) {
		t.Fatal("incomplete synthetic chunk", n, err)
	}
	b := syntheticBinding{e.Local.Source.ProjectID, e.Local.CheckpointID, "memory", 0, size}
	sealed, err := b.seal(ephemeralCheckpointKey(t), raw)
	if err != nil {
		t.Fatal(err)
	}
	return chunkKey(b.Project, b.Checkpoint, b.Role, b.Index, sumBytes(sealed)), sealed
}

func TestSyntheticProtectedChunkBoundary(t *testing.T) {
	const overhead = 12 + 16 // random nonce and GCM tag
	const maxPlaintext = snapshotexport.ChunkBytes - overhead
	for _, size := range []int64{maxPlaintext, maxPlaintext + 1, snapshotexport.ChunkBytes} {
		key, body := SyntheticProtectedChunk(t, size)
		limit, pin, err := ObjectLimit(key)
		if err != nil || limit != snapshotexport.ChunkBytes || pin != sumBytes(body) {
			t.Fatal("unexpected checkpoint chunk contract", limit, err)
		}
		if got := int64(len(body)); got != size+overhead || (got > limit) != (size > maxPlaintext) {
			t.Fatalf("plaintext %d sealed to %d bytes with object limit %d", size, got, limit)
		}
	}
}

// Exercise one synthetic encrypted object across fresh store handles.
// The independent pin belongs to the staging record, never to the store.
// No code here is a production format or a guest memory export.
func TestSyntheticProtectedRetryUsesStagedCiphertext(t *testing.T) {
	raw := bytes.Repeat([]byte{0x71}, 4096)
	key := ephemeralCheckpointKey(t)
	e, _ := publicationFixture()
	binding := syntheticBinding{e.Local.Source.ProjectID, e.Local.CheckpointID, "memory", 1, int64(len(raw))}
	sealed, err := binding.seal(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	pin := sumBytes(sealed)
	name := chunkKey(binding.Project, binding.Checkpoint, binding.Role, binding.Index, pin)
	retry := func(b *publicationCut, grant cipher.AEAD, staged []byte) error {
		if _, err := binding.open(grant, "aead-v1", pin, staged); err != nil {
			return err
		}
		return publishObject(t.Context(), b, name, staged)
	}
	for _, cut := range []string{"before-put", "open", "read", "close"} {
		t.Run(cut, func(t *testing.T) {
			first := &publicationCut{fixtureStore: fixtureStore{loseAck: true}, key: name, stage: cut}
			want := map[string]error{"before-put": io.ErrShortWrite, "open": io.ErrClosedPipe, "read": io.ErrUnexpectedEOF, "close": io.ErrClosedPipe}
			if err := retry(first, key, sealed); !errors.Is(err, want[cut]) {
				t.Fatal("wrong interruption", err)
			}
			if len(first.puts) != 1 || first.puts[0] != name || len(first.opens) != 1 || first.opens[0] != name || first.closed != (cut == "read" || cut == "close") {
				t.Fatal("unexpected object access or close")
			}
			stored, present := first.objects[name]
			if present != (cut != "before-put") || (present && !bytes.Equal(stored, sealed)) {
				t.Fatal("wrong bytes after cut")
			}
			next := &publicationCut{fixtureStore: fixtureStore{objects: first.objects}}
			resealed, err := binding.seal(key, raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range [][]byte{nil, raw, resealed} {
				if err := retry(next, key, bad); err == nil {
					t.Fatal("accepted missing, plaintext or freshly encrypted staging")
				}
			}
			if err := retry(next, nil, sealed); !errors.Is(err, ErrProtectionUnsupported) {
				t.Fatal("missing grant", err)
			}
			if err := retry(next, ephemeralCheckpointKey(t), sealed); err == nil {
				t.Fatal("unrelated key accepted")
			}
			if len(next.puts) != 0 || len(next.opens) != 0 {
				t.Fatal("invalid staging accessed the store")
			}
			if err := retry(next, key, bytes.Clone(sealed)); err != nil {
				t.Fatal(err)
			}
			if len(next.puts) != 1 || len(next.opens) != 1 || len(next.objects) != 1 || !bytes.Equal(next.objects[name], sealed) {
				t.Fatal("retry changed object or skipped readback")
			}
			recovered, err := binding.open(key, "aead-v1", pin, next.objects[name])
			if err != nil || !bytes.Equal(recovered, raw) {
				t.Fatal("recovery failed", err)
			}
		})
	}
	t.Run("ambiguous write with conflicting readback", func(t *testing.T) {
		first := &publicationCut{fixtureStore: fixtureStore{loseAck: true}, key: name, stage: "open"}
		if err := retry(first, key, sealed); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("expected lost acknowledgement", err)
		}
		first.objects[name][0] ^= 1
		conflict := bytes.Clone(first.objects[name])
		next := &publicationCut{fixtureStore: fixtureStore{objects: first.objects}}
		if err := retry(next, key, sealed); !errors.Is(err, snapshotpublication.ErrConflict) {
			t.Fatal("expected conflict", err)
		}
		if len(next.objects) != 1 || !bytes.Equal(next.objects[name], conflict) {
			t.Fatal("conflict overwritten")
		}
	})
}
