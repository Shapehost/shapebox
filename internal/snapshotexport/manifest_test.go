package snapshotexport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func testManifest() Manifest {
	h := strings.Repeat("a", 64)
	return Manifest{Version: Version, Format: Format, ChunkBytes: ChunkBytes, ProjectID: "project-1", SnapshotID: strings.Repeat("b", 32), SourceManifestSHA256: h,
		Root: Disk{Bytes: ChunkBytes + 3, SHA256: h, Extents: []Extent{{Role: "root", Offset: 0, Length: ChunkBytes, Encoding: "raw", SHA256: h}, {Role: "root", Offset: ChunkBytes, Length: 3, Encoding: "zero", SHA256: zeroDigest(3)}}},
		Data: Disk{Bytes: 1, SHA256: zeroDigest(1), Extents: []Extent{{Role: "data", Offset: 0, Length: 1, Encoding: "zero", SHA256: zeroDigest(1)}}}}
}
func TestCanonicalRoundTripAndIdentityBinding(t *testing.T) {
	m := testManifest()
	raw, e := m.Canonical()
	if e != nil {
		t.Fatal(e)
	}
	digest, e := m.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatal("hash is not exact publication bytes")
	}
	var reordered map[string]any
	if e = json.Unmarshal(raw, &reordered); e != nil {
		t.Fatal(e)
	}
	alternate, e := json.MarshalIndent(reordered, "", " ")
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := Decode(bytes.NewReader(alternate))
	if e != nil {
		t.Fatal(e)
	}
	canonical, e := decoded.Canonical()
	if e != nil || !bytes.Equal(raw, canonical) {
		t.Fatal("representation changed", e)
	}
	for _, change := range []func(*Manifest){func(m *Manifest) { m.ProjectID = "other" }, func(m *Manifest) { m.SnapshotID = strings.Repeat("c", 32) }, func(m *Manifest) { m.SourceManifestSHA256 = strings.Repeat("c", 64) }, func(m *Manifest) { m.Root.SHA256 = strings.Repeat("c", 64) }, func(m *Manifest) { m.Data.SHA256 = strings.Repeat("c", 64) }} {
		altered := testManifest()
		change(&altered)
		got, e := altered.SHA256()
		if e != nil || got == digest {
			t.Fatal("identity not bound", e)
		}
	}
}
func TestValidateRejectsInvalidMaps(t *testing.T) {
	tests := map[string]func(*Manifest){
		"zero encoded raw": func(m *Manifest) { m.Data.Extents[0].Encoding = "raw" },
		"version":          func(m *Manifest) { m.Version++ }, "format": func(m *Manifest) { m.Format = "gzip" }, "chunking": func(m *Manifest) { m.ChunkBytes-- },
		"project path": func(m *Manifest) { m.ProjectID = "../project" }, "project URL": func(m *Manifest) { m.ProjectID = "https://host" }, "project long": func(m *Manifest) { m.ProjectID = strings.Repeat("p", 129) }, "snapshot": func(m *Manifest) { m.SnapshotID = "../snapshot" }, "source digest": func(m *Manifest) { m.SourceManifestSHA256 = strings.Repeat("A", 64) },
		"empty root": func(m *Manifest) { m.Root.Bytes = 0 }, "negative data": func(m *Manifest) { m.Data.Bytes = -1 }, "overflow": func(m *Manifest) { m.Root.Bytes = math.MaxInt64; m.Data.Bytes = math.MaxInt64 }, "combined size": func(m *Manifest) { m.Root.Bytes = MaxLogicalBytes; m.Data.Bytes = 1 },
		"missing extent": func(m *Manifest) { m.Root.Extents = m.Root.Extents[:1] }, "extra extent": func(m *Manifest) { m.Data.Extents = append(m.Data.Extents, m.Data.Extents[0]) }, "gap": func(m *Manifest) { m.Root.Extents[1].Offset++ }, "overlap": func(m *Manifest) { m.Root.Extents[1].Offset-- }, "negative offset": func(m *Manifest) { m.Root.Extents[0].Offset = -1 }, "overflow offset": func(m *Manifest) { m.Root.Extents[1].Offset = math.MaxInt64 }, "overflow length": func(m *Manifest) { m.Root.Extents[0].Length = math.MaxInt64 }, "short nonfinal": func(m *Manifest) { m.Root.Extents[0].Length-- }, "long final": func(m *Manifest) { m.Root.Extents[1].Length++ }, "empty extent": func(m *Manifest) { m.Data.Extents[0].Length = 0 }, "swapped role": func(m *Manifest) { m.Root.Extents[0].Role = "data" }, "encoding": func(m *Manifest) { m.Root.Extents[0].Encoding = "gzip" }, "zero digest": func(m *Manifest) { m.Data.Extents[0].SHA256 = strings.Repeat("a", 64) }, "raw digest": func(m *Manifest) { m.Root.Extents[0].SHA256 = "s3://object" }, "disk digest": func(m *Manifest) { m.Root.SHA256 = "" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			m := testManifest()
			change(&m)
			if m.Validate() == nil {
				t.Fatal("accepted invalid map")
			}
			if _, e := m.Canonical(); e == nil {
				t.Fatal("published invalid map")
			}
			if _, e := m.SHA256(); e == nil {
				t.Fatal("hashed invalid map")
			}
		})
	}
}
func TestDecodeRejectsAmbiguousAndUnboundedJSON(t *testing.T) {
	raw, _ := testManifest().Canonical()
	s := string(raw)
	tests := map[string]string{
		"unknown": strings.Replace(s, `"version":1`, `"unknown":1,"version":1`, 1), "duplicate identity": strings.Replace(s, `"version":1`, `"project_id":"other","version":1`, 1), "duplicate nested": strings.Replace(s, `"offset":0`, `"offset":1,"offset":0`, 1), "case alias": strings.Replace(s, `"version"`, `"Version"`, 1), "missing zero field": strings.Replace(s, `"offset":0,`, "", 1), "null zero field": strings.Replace(s, `"offset":0`, `"offset":null`, 1), "null root": `null`, "trailing": s + ` {}`, "truncated": s[:len(s)-1], "float": strings.Replace(s, `"version":1`, `"version":1.0`, 1), "too large": strings.Repeat(" ", MaxJSONBytes+1), "deep": strings.Repeat("[", 10) + "0" + strings.Repeat("]", 10),
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, e := Decode(strings.NewReader(input)); e == nil {
				t.Fatal("accepted malformed JSON")
			}
		})
	}
	if _, e := Decode(nil); e == nil {
		t.Fatal("nil input")
	}
}
func TestMaximumCoverageAndDescriptorBound(t *testing.T) {
	m := testManifest()
	m.Root.Bytes = MaxLogicalBytes - ChunkBytes
	m.Data.Bytes = ChunkBytes
	h := strings.Repeat("a", 64)
	m.Root.Extents = make([]Extent, MaxChunks-1)
	for i := range m.Root.Extents {
		m.Root.Extents[i] = Extent{Role: "root", Offset: int64(i) * ChunkBytes, Length: ChunkBytes, Encoding: "raw", SHA256: h}
	}
	m.Data.Extents = []Extent{{Role: "data", Offset: 0, Length: ChunkBytes, Encoding: "raw", SHA256: h}}
	if e := m.Validate(); e != nil {
		t.Fatal("maximum supported map", e)
	}
	raw, e := m.Canonical()
	if e != nil || len(raw) > MaxJSONBytes {
		t.Fatal("maximum map not publishable", len(raw), e)
	}
	// A pair can stay within logical size while exceeding the descriptor bound
	// because each disk's final partial chunk consumes a separate descriptor.
	m.Root.Bytes++
	m.Root.Extents = append(m.Root.Extents, Extent{Role: "root", Offset: MaxLogicalBytes - ChunkBytes, Length: 1, Encoding: "raw", SHA256: h})
	m.Data.Bytes--
	m.Data.Extents[0].Length--
	if e := m.Validate(); e == nil {
		t.Fatal("too many combined descriptors")
	}
}
