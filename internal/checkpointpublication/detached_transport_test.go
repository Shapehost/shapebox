package checkpointpublication

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/hex"
	"io"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Offline experiment only. Keep the existing 8 MiB immutable-object limit.
// Move the random GCM nonce and tag into an encrypted envelope around the
// existing synthetic index, in nonzero extent order (memory, then state).
const detachedOverhead = 12 + 16

func detachedContext(spec snapshotexport.SourceSpec) ([]byte, int, error) {
	aad, size, err := syntheticIndexContext(spec)
	if err != nil {
		return nil, 0, err
	}
	return append([]byte("synthetic-detached-v1\x00"), aad...), size + detachedOverhead, nil
}

func detachedBinding(spec snapshotexport.SourceSpec, c snapshotexport.Chunk) syntheticBinding {
	return syntheticBinding{spec.ProjectID, spec.SnapshotID, storeRole(true, c.Extent.Role), c.Index, c.Extent.Length}
}

// Only called with the built-in synthetic fixture. No caller-supplied input.
func stageDetached(t *testing.T, key cipher.AEAD) (snapshotexport.SourceSpec, []byte, map[string][]byte) {
	t.Helper()
	e, in := publicationFixture()
	h, _, err := e.header()
	if err != nil {
		t.Fatal(err)
	}
	a := e.Local.Artifacts
	spec := snapshotexport.SourceSpec{ProjectID: h.ProjectID, SnapshotID: h.CheckpointID, SourceManifestSHA256: h.LocalManifestSHA256,
		Root: snapshotexport.DiskSpec{Bytes: a.Memory.Bytes, SHA256: a.Memory.SHA256},
		Data: snapshotexport.DiskSpec{Bytes: a.State.Bytes, SHA256: a.State.SHA256}}
	aad, _, err := detachedContext(spec)
	if err != nil || key == nil || key.Overhead() != detachedOverhead {
		t.Fatal("unexpected context or cipher")
	}
	pins := make(map[syntheticBinding]string)
	staged := make(map[string][]byte)
	var trailer []byte
	layout, err := snapshotexport.Scan(t.Context(), spec, in.Memory, in.State, func(_ context.Context, c snapshotexport.Chunk, raw []byte) error {
		b := detachedBinding(spec, c)
		full, err := b.seal(key, raw)
		if err != nil {
			return err
		}
		body := full[12 : len(full)-16]
		if bytes.Equal(body, raw) {
			return ErrInvalid
		}
		trailer = append(trailer, full[:12]...)
		trailer = append(trailer, full[len(full)-16:]...)
		pin := sumBytes(body)
		pins[b] = pin
		name := chunkKey(b.Project, b.Checkpoint, b.Role, b.Index, pin)
		limit, digest, err := ObjectLimit(name)
		if err != nil || digest != pin || int64(len(body)) != b.Length || b.Length > limit {
			return ErrInvalid
		}
		staged[name] = bytes.Clone(body)
		return nil
	})
	if err != nil || len(staged) != 3 {
		t.Fatal("stage synthetic objects", err)
	}
	index, err := sealSyntheticIndex(key, spec, layout, pins)
	if err != nil {
		t.Fatal(err)
	}
	return spec, key.Seal(nil, nil, append(index, trailer...), aad), staged
}

// Authenticate the entire envelope and both reconstructed artifacts. The
// independently retained digest is never supplied by the object store.
func verifyDetached(ctx context.Context, key cipher.AEAD, spec snapshotexport.SourceSpec, pin string, index []byte, get func(string, int64) ([]byte, error)) error {
	aad, n, err := detachedContext(spec)
	if err != nil || key == nil || key.Overhead() != detachedOverhead || len(index) > snapshotexport.MaxJSONBytes || sumBytes(index) != pin {
		return ErrInvalid
	}
	plain, err := key.Open(nil, nil, index, aad)
	if err != nil || len(plain) < n {
		return ErrInvalid
	}
	defer clear(plain)
	layout, pins, err := openSyntheticIndex(key, spec, sumBytes(plain[:n]), plain[:n])
	trailer := plain[n:]
	if err != nil || len(trailer) != len(pins)*detachedOverhead {
		return ErrInvalid
	}
	var memory, state scratchDigest
	err = snapshotexport.Reconstruct(ctx, layout, &memory, &state, func(_ context.Context, c snapshotexport.Chunk) (io.ReadCloser, error) {
		b := detachedBinding(spec, c)
		digest, ok := pins[b]
		if !ok || len(trailer) < detachedOverhead {
			return nil, ErrInvalid
		}
		body, err := get(chunkKey(b.Project, b.Checkpoint, b.Role, b.Index, digest), b.Length)
		if err != nil {
			return nil, err
		}
		if int64(len(body)) != b.Length || sumBytes(body) != digest {
			return nil, ErrInvalid
		}
		full := append(bytes.Clone(trailer[:12]), body...)
		full = append(full, trailer[12:detachedOverhead]...)
		trailer = trailer[detachedOverhead:]
		raw, err := key.Open(nil, nil, full, b.aad())
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		return err
	}
	if len(trailer) != 0 || memory.n != spec.Root.Bytes || state.n != spec.Data.Bytes || hex.EncodeToString(memory.h.Sum(nil)) != spec.Root.SHA256 || hex.EncodeToString(state.h.Sum(nil)) != spec.Data.SHA256 {
		return ErrInvalid
	}
	return nil
}

func exerciseDetached(t *testing.T, store snapshotpublication.Backend) {
	t.Helper()
	ctx := t.Context()
	e, _ := publicationFixture()
	scope := fixtureKeyScope{"alpha", e.Local.Source.ProjectID, e.Local.CheckpointID}
	manager := fixtureKeyManager{deployment: scope.Deployment, current: 1, versions: map[int]cipher.AEAD{1: ephemeralCheckpointKey(t)}, grants: make(map[*fixtureKeyGrant]fixtureKeyGrant), revoked: make(map[string]bool), approved: map[fixtureKeyGrant]bool{{"source", scope, true}: true, {"source", scope, false}: true, {"target", scope, false}: true}}
	key, wrapped := manager.generate(t, manager.authorize("source", scope, true))
	spec, index, staged := stageDetached(t, key)
	pin := sumBytes(index)
	name := manifestKey(spec.ProjectID, spec.SnapshotID)
	count := 0
	retry := func(k cipher.AEAD, body []byte) error {
		// Any missing or damaged stage must fail before contacting the store.
		verified := make(map[string][]byte)
		if err := verifyDetached(ctx, k, spec, pin, body, func(s string, _ int64) ([]byte, error) {
			b, ok := staged[s]
			if !ok || verified[s] != nil {
				return nil, ErrInvalid
			}
			verified[s] = b
			return b, nil
		}); err != nil {
			return err
		}
		if len(verified) != len(staged) {
			return ErrInvalid
		}
		for s, b := range verified {
			count++
			if err := publishObject(ctx, store, s, b); err != nil {
				return err
			}
		}
		count++
		return publishObject(ctx, store, name, body)
	}
	if retry(nil, index) == nil || retry(ephemeralCheckpointKey(t), index) == nil || retry(key, index[1:]) == nil {
		t.Fatal("invalid index or key accepted")
	}
	for s, b := range staged {
		delete(staged, s)
		if retry(key, index) == nil {
			t.Fatal("missing staged ciphertext accepted")
		}
		staged[s] = b
		b[0] ^= 1
		if retry(key, index) == nil {
			t.Fatal("damaged staged ciphertext accepted")
		}
		b[0] ^= 1
		break
	}
	extra := []byte("unrelated")
	extraName := chunkKey(spec.ProjectID, spec.SnapshotID, "memory", 2, sumBytes(extra))
	if _, _, err := ObjectLimit(extraName); err != nil {
		t.Fatal(err)
	}
	staged[extraName] = extra
	if retry(key, index) == nil {
		t.Fatal("unreferenced chunk accepted")
	}
	delete(staged, extraName)
	if count != 0 {
		t.Fatal("invalid staging accessed storage")
	}
	if err := retry(key, index); err != nil {
		t.Fatal(err)
	}
	key = nil
	clear(manager.grants)
	fresh := manager.recover(t, manager.authorize("source", scope, false), wrapped)
	if err := retry(fresh, index); err != nil || count != 8 {
		t.Fatal("immutable replay", err)
	}
	clear(staged)
	clear(index)
	fresh = nil
	clear(manager.grants)
	manager.revoked["source"] = true
	manager.current = 2
	manager.versions[2] = ephemeralCheckpointKey(t)
	if manager.authorize("source", scope, true) != nil || manager.authorize("source", scope, false) != nil {
		t.Fatal("revoked source received grant")
	}
	target := manager.recover(t, manager.authorize("target", scope, false), wrapped)
	recovered, err := readObject(ctx, store, name, snapshotexport.MaxJSONBytes)
	if err != nil {
		t.Fatal(err)
	}
	cache := make(map[string][]byte)
	get := func(s string, n int64) ([]byte, error) {
		b, err := readObject(ctx, store, s, n)
		if err == nil {
			cache[s] = b
		}
		return b, err
	}
	if err := verifyDetached(ctx, target, spec, pin, recovered, get); err != nil {
		t.Fatal(err)
	}
	// Replay the verified reads offline so endpoint failures cannot satisfy
	// negative assertions. Check where each refusal occurred.
	reject := func(label string, digest string, envelope []byte, truncate bool, wantReads int) {
		t.Helper()
		reads := 0
		err := verifyDetached(ctx, target, spec, digest, envelope, func(s string, n int64) ([]byte, error) {
			reads++
			b := cache[s]
			if int64(len(b)) != n {
				t.Fatal("unexpected object", s)
			}
			if truncate {
				b = b[:len(b)-1]
			}
			return b, nil
		})
		if err == nil || reads != wantReads {
			t.Fatalf("%s: reads=%d want=%d err=%v", label, reads, wantReads, err)
		}
	}
	reject("wrong pin", sumBytes(extra), recovered, false, 0)
	reject("short body", pin, recovered, true, 1)
	aad, n, _ := detachedContext(spec)
	plain, err := target.Open(nil, nil, recovered, aad)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	forge := func(label string, bad []byte, reads int) {
		t.Helper()
		forged := target.Seal(nil, nil, bad, aad)
		reject(label, sumBytes(forged), forged, false, reads)
	}
	forge("short trailer", plain[:len(plain)-1], 0)
	forge("long trailer", append(bytes.Clone(plain), 0), 0)
	plain[n] ^= 1
	forge("changed memory nonce", plain, 1)
	plain[n] ^= 1
	plain[len(plain)-1] ^= 1
	forge("changed state tag", plain, 3)
	t.Logf("verified memory=%d state=%d index=%d", spec.Root.Bytes, spec.Data.Bytes, len(recovered))
}

func TestDetachedSyntheticTransport(t *testing.T) {
	exerciseDetached(t, &fixtureStore{loseAck: true})
}
func TestDetachedSyntheticMinIO(t *testing.T) {
	withSyntheticMinIO(t, func(b checkpointMinIO, _ string, _ aws.Credentials) { exerciseDetached(t, b) })
}

// Size the dense case without allocating guest memory. These are placeholder
// metadata bytes only. No chunk or payload is generated at this scale.
func TestDetachedSyntheticIndexBound(t *testing.T) {
	fixture, _ := publicationFixture()
	h, _, err := fixture.header()
	if err != nil {
		t.Fatal(err)
	}
	shape := fixture.Local.Resources
	shape.MemoryMiB = 65536
	if !shape.Valid() {
		t.Fatal("maximum memory shape refused")
	}
	shape.MemoryMiB++
	if shape.Valid() {
		t.Fatal("update synthetic memory bound")
	}
	spec := snapshotexport.SourceSpec{
		ProjectID: h.ProjectID, SnapshotID: h.CheckpointID, SourceManifestSHA256: h.LocalManifestSHA256,
		Root: snapshotexport.DiskSpec{Bytes: 64 << 30, SHA256: fixture.Local.Artifacts.Memory.SHA256},
		Data: snapshotexport.DiskSpec{Bytes: checkpoint.MaxStateBytes, SHA256: fixture.Local.Artifacts.State.SHA256},
	}
	aad, inner, err := detachedContext(spec)
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for role, size := range map[string]int64{"memory": spec.Root.Bytes, "state": spec.Data.Bytes} {
		chunks := int((size-1)/snapshotexport.ChunkBytes + 1)
		key := func(i int) string { return chunkKey(spec.ProjectID, spec.SnapshotID, role, i, spec.Root.SHA256) }
		if key(chunks-1) == "" || key(chunks) != "" {
			t.Fatal("unexpected object boundary", role)
		}
		records += chunks
	}
	key := ephemeralCheckpointKey(t)
	sealed := key.Seal(nil, nil, make([]byte, inner+records*detachedOverhead), aad)
	limit, _, err := ObjectLimit(manifestKey(spec.ProjectID, spec.SnapshotID))
	if err != nil || len(sealed) != records*(syntheticRecordBytes+detachedOverhead)+2*detachedOverhead || int64(len(sealed)) > limit {
		t.Fatalf("dense index size=%d limit=%d err=%v", len(sealed), limit, err)
	}
	t.Logf("dense records=%d index bytes=%d limit=%d", records, len(sealed), limit)
}
