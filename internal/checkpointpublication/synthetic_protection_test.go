package checkpointpublication

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// M5-06 §2.5 experiment only. Only the reconstruction test models wrapping. No transport or production manifest.
// A nil key models failed access. The only source is publicationFixture.
func ephemeralCheckpointKey(t *testing.T) cipher.AEAD {
	t.Helper()
	var key [32]byte
	rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		t.Fatal(err)
	}
	// The standard library generates and prepends a random 96-bit nonce.
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// Derive the context from independent evidence and the expected extent,
// never from fields supplied alongside the ciphertext.
type syntheticBinding struct {
	Project, Checkpoint, Role string
	Index                     int
	Length                    int64
}

func (b syntheticBinding) aad() []byte {
	// Fixed fields and types. JSON separates adjacent identifiers unambiguously.
	raw, err := json.Marshal(struct {
		Domain string
		syntheticBinding
	}{"synthetic-checkpoint-chunk/aead-v1", b})
	if err != nil {
		panic(err)
	}
	return raw
}

func (b syntheticBinding) seal(key cipher.AEAD, raw []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrProtectionUnsupported
	}
	if b.Length <= 0 || b.Length > snapshotexport.ChunkBytes || int64(len(raw)) != b.Length {
		return nil, ErrInvalid
	}
	return key.Seal(nil, nil, raw, b.aad()), nil
}

func (b syntheticBinding) open(key cipher.AEAD, mode, pin string, sealed []byte) ([]byte, error) {
	if key == nil || mode != "aead-v1" {
		return nil, ErrProtectionUnsupported
	}
	if b.Length <= 0 || b.Length > snapshotexport.ChunkBytes ||
		int64(len(sealed)) != b.Length+int64(key.Overhead()) || sumBytes(sealed) != pin {
		return nil, ErrInvalid
	}
	return key.Open(nil, nil, sealed, b.aad())
}

// The synthetic index is independent of the plaintext publication format.
// Each extent has one fixed-size record in memory-then-state order. A zero
// extent has no object pin. Derive all geometry from the trusted source.
const syntheticRecordBytes = 1 + 2*sha256.Size

func syntheticIndexContext(spec snapshotexport.SourceSpec) ([]byte, int, error) {
	if err := spec.Validate(); err != nil {
		return nil, 0, err
	}
	n := int((spec.Root.Bytes-1)/snapshotexport.ChunkBytes + (spec.Data.Bytes-1)/snapshotexport.ChunkBytes + 2)
	aad, err := json.Marshal(struct {
		Domain string
		Source snapshotexport.SourceSpec
	}{"synthetic-checkpoint-index/aead-v1", spec})
	return aad, n * syntheticRecordBytes, err
}

func sealSyntheticIndex(key cipher.AEAD, spec snapshotexport.SourceSpec, layout snapshotexport.Manifest, pins map[syntheticBinding]string) ([]byte, error) {
	aad, size, err := syntheticIndexContext(spec)
	if key == nil || err != nil || layout.Validate() != nil || layout.ProjectID != spec.ProjectID || layout.SnapshotID != spec.SnapshotID ||
		layout.SourceManifestSHA256 != spec.SourceManifestSHA256 || layout.Root.Bytes != spec.Root.Bytes || layout.Root.SHA256 != spec.Root.SHA256 ||
		layout.Data.Bytes != spec.Data.Bytes || layout.Data.SHA256 != spec.Data.SHA256 {
		return nil, ErrInvalid
	}
	plain := make([]byte, 0, size)
	defer func() { clear(plain) }()
	used := 0
	for _, disk := range []snapshotexport.Disk{layout.Root, layout.Data} {
		for i, e := range disk.Extents {
			var record [syntheticRecordBytes]byte
			if _, err := hex.Decode(record[1:1+sha256.Size], []byte(e.SHA256)); err != nil {
				return nil, ErrInvalid
			}
			if e.Encoding == "raw" {
				b := syntheticBinding{spec.ProjectID, spec.SnapshotID, storeRole(true, e.Role), i, e.Length}
				pin := pins[b]
				if !publicationDigest.MatchString(pin) {
					return nil, ErrInvalid
				}
				record[0] = 1
				if _, err := hex.Decode(record[1+sha256.Size:], []byte(pin)); err != nil {
					return nil, ErrInvalid
				}
				used++
			}
			plain = append(plain, record[:]...)
		}
	}
	if used != len(pins) || len(plain) != size {
		return nil, ErrInvalid
	}
	return key.Seal(nil, nil, plain, aad), nil
}

func openSyntheticIndex(key cipher.AEAD, spec snapshotexport.SourceSpec, pin string, sealed []byte) (snapshotexport.Manifest, map[syntheticBinding]string, error) {
	var empty snapshotexport.Manifest
	aad, size, err := syntheticIndexContext(spec)
	if key == nil || err != nil || len(sealed) != size+key.Overhead() || sumBytes(sealed) != pin {
		return empty, nil, ErrInvalid
	}
	raw, err := key.Open(nil, nil, sealed, aad)
	if err != nil {
		return empty, nil, ErrInvalid
	}
	defer clear(raw)
	m := snapshotexport.Manifest{Version: snapshotexport.Version, Format: snapshotexport.Format, ChunkBytes: snapshotexport.ChunkBytes, ProjectID: spec.ProjectID, SnapshotID: spec.SnapshotID, SourceManifestSHA256: spec.SourceManifestSHA256}
	pins := make(map[syntheticBinding]string)
	for _, pair := range []struct {
		role string
		src  snapshotexport.DiskSpec
		dst  *snapshotexport.Disk
	}{{"root", spec.Root, &m.Root}, {"data", spec.Data, &m.Data}} {
		pair.dst.Bytes, pair.dst.SHA256 = pair.src.Bytes, pair.src.SHA256
		for off := int64(0); off < pair.src.Bytes; off += snapshotexport.ChunkBytes {
			record := raw[:syntheticRecordBytes]
			raw = raw[syntheticRecordBytes:]
			e := snapshotexport.Extent{Role: pair.role, Offset: off, Length: min(pair.src.Bytes-off, snapshotexport.ChunkBytes), SHA256: hex.EncodeToString(record[1 : 1+sha256.Size])}
			object := record[1+sha256.Size:]
			switch record[0] {
			case 0:
				if [sha256.Size]byte(object) != [sha256.Size]byte{} {
					return empty, nil, ErrInvalid
				}
				e.Encoding = "zero"
			case 1:
				e.Encoding = "raw"
				b := syntheticBinding{spec.ProjectID, spec.SnapshotID, storeRole(true, pair.role), len(pair.dst.Extents), e.Length}
				pins[b] = hex.EncodeToString(object)
			default:
				return empty, nil, ErrInvalid
			}
			pair.dst.Extents = append(pair.dst.Extents, e)
		}
	}
	if len(raw) != 0 || m.Validate() != nil {
		return empty, nil, ErrInvalid
	}
	return m, pins, nil
}

func TestSyntheticProtectedCheckpointReconstruction(t *testing.T) {
	e, in := publicationFixture()
	h, _, err := e.header()
	if err != nil {
		t.Fatal(err)
	}
	// Changing just the mode must still be refused by the existing decoder.
	h.Protection.Mode = "aead-v1"
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeManifest(raw, sumBytes(raw), e); !errors.Is(err, ErrProtectionUnsupported) {
		t.Fatalf("unexpected protection gate result: %v", err)
	}

	scope := fixtureKeyScope{"alpha", h.ProjectID, h.CheckpointID}
	manager := fixtureKeyManager{deployment: scope.Deployment, current: 1, versions: map[int]cipher.AEAD{1: ephemeralCheckpointKey(t)}, grants: make(map[*fixtureKeyGrant]fixtureKeyGrant), revoked: make(map[string]bool), approved: map[fixtureKeyGrant]bool{{"source", scope, true}: true, {"replacement", scope, false}: true}}
	key, wrapped := manager.generate(t, manager.authorize("source", scope, true))
	a := e.Local.Artifacts
	spec := snapshotexport.SourceSpec{
		ProjectID: h.ProjectID, SnapshotID: h.CheckpointID, SourceManifestSHA256: h.LocalManifestSHA256,
		Root: snapshotexport.DiskSpec{Bytes: a.Memory.Bytes, SHA256: a.Memory.SHA256},
		Data: snapshotexport.DiskSpec{Bytes: a.State.Bytes, SHA256: a.State.SHA256},
	}
	bind := func(c snapshotexport.Chunk) syntheticBinding {
		return syntheticBinding{h.ProjectID, h.CheckpointID, storeRole(true, c.Extent.Role), c.Index, c.Extent.Length}
	}
	pins := make(map[syntheticBinding]string)
	bodies := make(map[string][]byte)
	m, err := snapshotexport.Scan(t.Context(), spec, in.Memory, in.State, func(_ context.Context, c snapshotexport.Chunk, raw []byte) error {
		b := bind(c)
		sealed, err := b.seal(key, raw)
		if err != nil {
			return err
		}
		pin := sumBytes(sealed)
		pins[b], bodies[pin] = pin, sealed
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The pair codec emits two nonzero memory chunks and one state chunk.
	// The remaining fourteen memory chunks are sparse.
	if len(pins) != 3 || len(bodies) != 3 {
		t.Fatal("unexpected encrypted chunk count")
	}
	sealed, err := sealSyntheticIndex(key, spec, m, pins)
	if err != nil {
		t.Fatal(err)
	}
	indexPin := sumBytes(sealed)
	clear(pins)
	m = snapshotexport.Manifest{}
	key = nil
	clear(manager.grants)
	manager.revoked["source"] = true
	manager.current = 2
	manager.versions[2] = ephemeralCheckpointKey(t)
	target := manager.authorize("replacement", scope, false)
	t.Run("independent deployment with identical wrapping material", func(t *testing.T) {
		// Keep the project, checkpoint, node names, wrapping key and version
		// identical. Each manager issues and validates its own grants.
		other := scope
		other.Deployment = "beta"
		peer := fixtureKeyManager{
			deployment: other.Deployment, current: wrapped.version,
			versions: map[int]cipher.AEAD{wrapped.version: manager.versions[wrapped.version]},
			grants:   make(map[*fixtureKeyGrant]fixtureKeyGrant),
			approved: map[fixtureKeyGrant]bool{
				{"source", other, true}:       true,
				{"replacement", other, false}: true,
			},
		}
		_, peerWrapped := peer.generate(t, peer.authorize("source", other, true))
		peerTarget := peer.authorize("replacement", other, false)
		peerKey := peer.recover(t, peerTarget, peerWrapped)
		if peerKey == nil || peerWrapped.version != wrapped.version {
			t.Fatal("peer could not recover its own key at the shared version")
		}
		if peer.recover(t, peerTarget, wrapped) != nil || manager.recover(t, target, peerWrapped) != nil {
			t.Fatal("local grant released a key wrapped for another deployment")
		}
		if peer.recover(t, target, wrapped) != nil || manager.recover(t, peerTarget, peerWrapped) != nil {
			t.Fatal("foreign grant and matching envelope accepted together")
		}
		if layout, objects, err := openSyntheticIndex(peerKey, spec, indexPin, sealed); err == nil || objects != nil || layout.Version != 0 {
			t.Fatal("peer key exposed the original deployment's layout")
		}
	})
	key = manager.recover(t, target, wrapped)
	m, pins, err = openSyntheticIndex(key, spec, indexPin, sealed)
	if err != nil || len(pins) != 3 {
		t.Fatal("replacement could not recover encrypted layout")
	}
	var memory, state scratchDigest
	err = snapshotexport.Reconstruct(t.Context(), m, &memory, &state, func(_ context.Context, c snapshotexport.Chunk) (io.ReadCloser, error) {
		b := bind(c)
		pin := pins[b]
		raw, err := b.open(key, "aead-v1", pin, bodies[pin])
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if memory.n != a.Memory.Bytes || hex.EncodeToString(memory.h.Sum(nil)) != a.Memory.SHA256 ||
		state.n != a.State.Bytes || hex.EncodeToString(state.h.Sum(nil)) != a.State.SHA256 {
		t.Fatal("reconstructed artifact differs from independent local pin")
	}
}

func TestSyntheticProtectedCheckpointRefusals(t *testing.T) {
	e, _ := publicationFixture()
	key := ephemeralCheckpointKey(t)
	raw := []byte("synthetic fixture only")
	b := syntheticBinding{e.Local.Source.ProjectID, e.Local.CheckpointID, "memory", 0, int64(len(raw))}
	if out, err := b.seal(nil, raw); err != ErrProtectionUnsupported || out != nil {
		t.Fatal("missing source key produced output")
	}
	sealed, err := b.seal(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := b.seal(key, raw)
	if err != nil || bytes.Equal(sealed[:12], retry[:12]) {
		t.Fatal("fresh encryption must use a fresh nonce")
	}
	pin := sumBytes(sealed)
	if out, err := b.open(key, "aead-v1", pin, sealed); err != nil || !bytes.Equal(out, raw) {
		t.Fatal("valid control chunk did not authenticate")
	}
	refuse := func(b syntheticBinding, key cipher.AEAD, mode, pin string, body []byte) {
		t.Helper()
		if out, err := b.open(key, mode, pin, body); err == nil || out != nil {
			t.Fatal("unverified plaintext returned")
		}
	}
	for _, mode := range []string{"", "none", "aead-v2"} {
		refuse(b, key, mode, pin, sealed)
	}
	refuse(b, nil, "aead-v1", pin, sealed)
	refuse(b, ephemeralCheckpointKey(t), "aead-v1", pin, sealed)
	refuse(b, key, "aead-v1", sumBytes(raw), raw)
	padded := make([]byte, len(sealed))
	copy(padded, raw)
	refuse(b, key, "aead-v1", sumBytes(padded), padded)
	refuse(b, key, "aead-v1", pin, retry) // Valid encryption, wrong ciphertext pin.
	for _, i := range []int{0, 12, len(sealed) - 1} {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		refuse(b, key, "aead-v1", sumBytes(bad), bad)
	}
	for name, change := range map[string]func(*syntheticBinding){
		"project":    func(x *syntheticBinding) { x.Project = strings.Repeat("b", 32) },
		"checkpoint": func(x *syntheticBinding) { x.Checkpoint = strings.Repeat("b", 32) },
		"role":       func(x *syntheticBinding) { x.Role = "state" },
		"index":      func(x *syntheticBinding) { x.Index++ },
		"length":     func(x *syntheticBinding) { x.Length++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := b
			change(&other)
			// Exercise authentication directly so even a length mismatch
			// cannot pass this test solely due to the size guard.
			if out, err := key.Open(nil, nil, sealed, other.aad()); err == nil || out != nil {
				t.Fatal("wrong context authenticated")
			}
		})
	}
}

func TestSyntheticProtectedIndexRefusals(t *testing.T) {
	key := ephemeralCheckpointKey(t)
	spec := snapshotexport.SourceSpec{
		ProjectID: "example", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: sumBytes([]byte("local")),
		Root: snapshotexport.DiskSpec{Bytes: 3, SHA256: sumBytes(make([]byte, 3))},
		Data: snapshotexport.DiskSpec{Bytes: 4, SHA256: sumBytes([]byte("test"))},
	}
	binding := syntheticBinding{spec.ProjectID, spec.SnapshotID, "state", 0, 4}
	pins := map[syntheticBinding]string{}
	layout, err := snapshotexport.Scan(t.Context(), spec, bytes.NewReader(make([]byte, 3)), strings.NewReader("test"), func(_ context.Context, c snapshotexport.Chunk, data []byte) error {
		body, err := binding.seal(key, data)
		if err == nil {
			pins[binding] = sumBytes(body)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealSyntheticIndex(key, spec, layout, pins)
	if err != nil {
		t.Fatal(err)
	}
	pin := sumBytes(sealed)
	m, read, err := openSyntheticIndex(key, spec, pin, sealed)
	if err != nil || len(read) != 1 || read[binding] != pins[binding] || m.Root.Extents[0].Encoding != "zero" {
		t.Fatal("valid layout failed")
	}
	refuse := func(k cipher.AEAD, s snapshotexport.SourceSpec, p string, b []byte) {
		t.Helper()
		got, objects, err := openSyntheticIndex(k, s, p, b)
		if err == nil || objects != nil || got.Version != 0 {
			t.Fatal("unverified layout returned")
		}
	}
	refuse(nil, spec, pin, sealed)
	refuse(ephemeralCheckpointKey(t), spec, pin, sealed)
	refuse(key, spec, sumBytes(nil), sealed)
	for _, change := range []func(*snapshotexport.SourceSpec){
		func(s *snapshotexport.SourceSpec) { s.ProjectID = "different" },
		func(s *snapshotexport.SourceSpec) { s.SnapshotID = strings.Repeat("b", 32) },
		func(s *snapshotexport.SourceSpec) { s.SourceManifestSHA256 = sumBytes(nil) },
		func(s *snapshotexport.SourceSpec) { s.Root.Bytes++ },
		func(s *snapshotexport.SourceSpec) { s.Data.SHA256 = sumBytes(nil) },
	} {
		other := spec
		change(&other)
		refuse(key, other, pin, sealed)
		if out, err := sealSyntheticIndex(key, other, layout, pins); err == nil || out != nil {
			t.Fatal("mismatched source sealed")
		}
	}
	for _, b := range [][]byte{sealed[:len(sealed)-1], append(bytes.Clone(sealed), 0)} {
		refuse(key, spec, sumBytes(b), b)
	}
	for _, at := range []int{0, 12, len(sealed) - 1} {
		b := bytes.Clone(sealed)
		b[at] ^= 1
		refuse(key, spec, sumBytes(b), b)
	}
	// Check the inner format even with a valid tag and matching outer pin.
	aad, _, err := syntheticIndexContext(spec)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := key.Open(nil, nil, sealed, aad)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{0, 1, 1 + sha256.Size, syntheticRecordBytes} {
		bad := bytes.Clone(plain)
		bad[at] ^= 2
		b := key.Seal(nil, nil, bad, aad)
		refuse(key, spec, sumBytes(b), b)
	}
	for _, extra := range []map[syntheticBinding]string{nil, {binding: "bad"}, {binding: pins[binding], {}: pin}} {
		if out, err := sealSyntheticIndex(key, spec, layout, extra); err == nil || out != nil {
			t.Fatal("inconsistent object pins sealed")
		}
	}
}
