package checkpoint

import (
	"encoding/json"
	"testing"
)

// FuzzDecodeManifest feeds checkpoint manifests to the canonical decoder. A
// manifest is written by the node and read back by the helper and recovery
// paths, where its SHA-256 binds authority. The decoder must accept only the
// exact canonical bytes within MaxManifestBytes: an accepted manifest is
// valid, re-encodes identically, and a duplicate or case-folded duplicate
// member is refused.
func FuzzDecodeManifest(f *testing.F) {
	m := fixtureManifest()
	raw, _ := json.Marshal(m)
	f.Add(raw)
	m.Network = networkFixture()
	raw, _ = json.Marshal(m)
	f.Add(raw)
	f.Add([]byte(`{"version":1}`))
	f.Add(append([]byte(`{"version":1,`), raw[1:]...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := DecodeManifest(raw)
		if err != nil {
			if got != (Manifest{}) {
				t.Fatal("refused manifest returned partial content")
			}
			return
		}
		if len(raw) > MaxManifestBytes || !got.Valid() {
			t.Fatal("accepted an oversized or invalid manifest")
		}
		canonical, e := json.Marshal(got.Canonical())
		if e != nil || string(canonical) != string(raw) {
			t.Fatal("accepted a non-canonical spelling")
		}
		again, e := DecodeManifest(canonical)
		if e != nil || again.SHA256() != got.SHA256() {
			t.Fatal("canonical manifest does not round trip")
		}
		for _, member := range []string{`"version":1,`, `"Version":1,`, `"KIND":"execution",`} {
			if _, e := DecodeManifest(append(append([]byte("{"), member...), raw[1:]...)); e == nil {
				t.Fatalf("duplicate member %s accepted", member)
			}
		}
	})
}
