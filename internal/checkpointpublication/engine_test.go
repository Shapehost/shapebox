package checkpointpublication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Two distinct nonzero pages and fourteen zero chunks. Generate the bytes
// lazily so synthetic guest RAM need not be held in memory during the test.
type syntheticRAM struct{}

func (syntheticRAM) ReadAt(buf []byte, off int64) (int, error) {
	if off >= 128<<20 {
		return 0, io.EOF
	}
	n := min(int64(len(buf)), 128<<20-off)
	clear(buf[:n])
	for i := range 2 {
		j := int64(i)*snapshotexport.ChunkBytes - off
		if j >= 0 && j < n {
			buf[j] = byte(i + 1)
		}
	}
	if n < int64(len(buf)) {
		return int(n), io.EOF
	}
	return int(n), nil
}
func publicationFixture() (Evidence, Files[io.ReaderAt]) {
	m := classFixtureManifest()
	m.Resources.MemoryMiB = 128
	m.Source.RuntimeProfileSHA256 = m.Resources.SHA256()
	artifact := func(s string) checkpoint.Artifact {
		return checkpoint.Artifact{Bytes: int64(len(s)), SHA256: sumBytes([]byte(s))}
	}
	m.Artifacts = checkpoint.Artifacts{Root: artifact("root"), Data: artifact("data"), State: artifact("state"),
		Memory: checkpoint.Artifact{Bytes: 128 << 20, SHA256: "9dee9203ea69f495e1c072d6edf7ed5c41bb7e866224025aea33eda206abcc18"}}
	return Evidence{m, m.SHA256(), sumBytes([]byte("suspend result")), sumBytes([]byte("kvm")), strings.Repeat("3", 32)},
		Files[io.ReaderAt]{strings.NewReader("root"), strings.NewReader("data"), syntheticRAM{}, strings.NewReader("state")}
}

type scratchDigest struct {
	h hash.Hash
	n int64
}

func (s *scratchDigest) WriteAt(p []byte, off int64) (int, error) {
	if off != s.n {
		return 0, ErrInvalid
	}
	if s.h == nil {
		s.h = sha256.New()
	}
	s.n += int64(len(p))
	return s.h.Write(p)
}
func exerciseRoundTrip(t *testing.T, b snapshotpublication.Backend) {
	t.Helper()
	e, in := publicationFixture()
	ctx := t.Context()
	pin, err := PublishCheckpoint(ctx, b, e, in)
	if err != nil {
		t.Fatal(err)
	}
	var root, data, memory, state scratchDigest
	out := Files[io.WriterAt]{&root, &data, &memory, &state}
	if err = RestoreCheckpointPinned(ctx, b, e, pin, out); err != nil {
		t.Fatal(err)
	}
	a := e.Local.Artifacts
	for w, want := range map[*scratchDigest]checkpoint.Artifact{&root: a.Root, &data: a.Data, &memory: a.Memory, &state: a.State} {
		if w.n != want.Bytes || hex.EncodeToString(w.h.Sum(nil)) != want.SHA256 {
			t.Fatal("scratch content differs")
		}
	}
}

type fixtureStore struct {
	objects    map[string][]byte
	puts       []string
	loseAck    bool
	failSuffix string
}

func (b *fixtureStore) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	b.puts = append(b.puts, key)
	if b.failSuffix != "" && strings.HasSuffix(key, b.failSuffix) {
		return io.ErrClosedPipe
	}
	if b.objects == nil {
		b.objects = map[string][]byte{}
	}
	if _, exists := b.objects[key]; exists {
		return errors.New("already present")
	}
	raw, err := io.ReadAll(body)
	if err != nil || int64(len(raw)) != size {
		return ErrInvalid
	}
	b.objects[key] = raw
	if b.loseAck {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func (b *fixtureStore) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	raw, ok := b.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

func TestPublicationAndScratch(t *testing.T) {
	b := &fixtureStore{loseAck: true}
	exerciseRoundTrip(t, b)
	if len(b.puts) != 7 || !strings.HasSuffix(b.puts[5], "/local-manifest.json") || !strings.HasSuffix(b.puts[6], "/durable-v1.json") {
		t.Fatal(b.puts)
	}
	e, in := publicationFixture()
	pin, err := PublishCheckpoint(t.Context(), b, e, in)
	if err != nil || pin != sumBytes(b.objects[b.puts[6]]) {
		t.Fatal("immutable replay", err)
	}
	var untouched [4]scratchDigest
	out := Files[io.WriterAt]{&untouched[0], &untouched[1], &untouched[2], &untouched[3]}
	refuse := func(e Evidence, p string) {
		t.Helper()
		if RestoreCheckpointPinned(t.Context(), b, e, p, out) == nil || (untouched != [4]scratchDigest{}) {
			t.Fatal("unverified input reached scratch")
		}
	}
	refuse(e, strings.Repeat("0", 64))
	wrong := e
	wrong.KVMPlatformSHA256 = sumBytes([]byte("different KVM"))
	refuse(wrong, pin)
	local := b.objects[b.puts[5]]
	b.objects[b.puts[5]] = append(bytes.Clone(local), ' ')
	refuse(e, pin)
	b.objects[b.puts[5]] = local
	raw := b.objects[b.puts[6]]
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), ' '),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"extents":[`), append([]byte(`"extents":[`), bytes.Repeat([]byte("null,"), 10000)...), 1),
	} {
		b.objects[b.puts[6]] = bad
		refuse(e, sumBytes(bad))
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.Artifacts.Memory.Extents[0].Role = "root" },
		func(m *Manifest) { m.Artifacts.Memory.Extents[1].Offset = 0 },
		func(m *Manifest) { m.Artifacts.State.SHA256 = m.Artifacts.Data.SHA256 },
		func(m *Manifest) { m.Artifacts.Memory.Extents[2].Encoding = "raw" },
		func(m *Manifest) { m.Class.Architecture = "arm64"; m.ClassSHA256 = m.Class.SHA256() },
		func(m *Manifest) { m.Protection.Mode = "aead-v1" },
		func(m *Manifest) { m.UploadedBy.NodeID = "other" },
		func(m *Manifest) { m.SuspendResultSHA256 = m.LocalManifestSHA256 },
	} {
		var x Manifest
		if err = json.Unmarshal(raw, &x); err != nil {
			t.Fatal(err)
		}
		change(&x)
		changed, _ := json.Marshal(x)
		if x.Protection.Mode == "aead-v1" {
			if _, err := DecodeManifest(changed, sumBytes(changed), e); !errors.Is(err, ErrProtectionUnsupported) {
				t.Fatal("wrong protection error", err)
			}
		}
		b.objects[b.puts[6]] = changed
		refuse(e, sumBytes(changed))
	}
	b.objects[b.puts[6]] = raw
	// Even with a correct manifest, positions cannot be interchanged.
	k1, k2 := b.puts[2], b.puts[3]
	b.objects[k1], b.objects[k2] = b.objects[k2], b.objects[k1]
	var root, data, memory, state scratchDigest
	out = Files[io.WriterAt]{&root, &data, &memory, &state}
	if RestoreCheckpointPinned(t.Context(), b, e, pin, out) == nil || memory.n != 0 || state.n != 0 {
		t.Fatal("swapped memory accepted")
	}
}

func TestPartialPublication(t *testing.T) {
	e, in := publicationFixture()
	b := &fixtureStore{failSuffix: "/local-manifest.json"}
	if pin, err := PublishCheckpoint(t.Context(), b, e, in); err == nil || pin != "" || len(b.puts) != 6 {
		t.Fatal("published incomplete set", err)
	}
	b.failSuffix = ""
	b.objects[b.puts[0]] = []byte("bad!")
	if pin, err := PublishCheckpoint(t.Context(), b, e, in); err == nil || pin != "" || len(b.puts) != 7 {
		t.Fatal("conflicting object accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := PublishCheckpoint(ctx, b, e, in); !errors.Is(err, context.Canceled) || len(b.puts) != 7 {
		t.Fatal("cancelled request", err)
	}
}

func TestImmutableConflict(t *testing.T) {
	for _, existing := range []string{"abc", "ab", "abcd"} {
		b := &fixtureStore{objects: map[string][]byte{"key": []byte(existing)}}
		if err := publishObject(t.Context(), b, "key", []byte("xyz")); !errors.Is(err, snapshotpublication.ErrConflict) || string(b.objects["key"]) != existing {
			t.Errorf("existing size %d: %v", len(existing), err)
		}
	}
}

type shortState struct{}

func (shortState) WriteAt(p []byte, _ int64) (int, error) { return len(p) - 1, nil }

func TestDiscardPartialRestore(t *testing.T) {
	e, in := publicationFixture()
	b := new(fixtureStore)
	pin, err := PublishCheckpoint(t.Context(), b, e, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{3, 4, 5, 6, -1} {
		var r, d, m, s scratchDigest
		out := Files[io.WriterAt]{&r, &d, &m, &s}
		if i < 0 {
			out.State = shortState{}
			err = RestoreCheckpointPinned(t.Context(), b, e, pin, out)
		} else {
			key := b.puts[i]
			original := b.objects[key]
			b.objects[key] = original[:len(original)-1]
			err = RestoreCheckpointPinned(t.Context(), b, e, pin, out)
			b.objects[key] = original
		}
		if err == nil || (i >= 5 && r.n+d.n+m.n+s.n != 0) || (i < 5 && (r.n != 4 || d.n != 4 || m.n == 0)) {
			t.Fatalf("fault %d: %v, scratch %d/%d/%d/%d", i, err, r.n, d.n, m.n, s.n)
		}
	}
}
