package checkpointpublication

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// FuzzDecodeManifest exercises the object-store input with independent
// suspend evidence. Re-pin mutations as well as trying stale pins so the
// fuzzer reaches structural checks instead of stopping at the first hash.
func FuzzDecodeManifest(f *testing.F) {
	e, in := publicationFixture()
	b := &fixtureStore{}
	pin, err := PublishCheckpoint(f.Context(), b, e, in)
	if err != nil {
		f.Fatal(err)
	}
	seed := b.objects[manifestKey(e.Local.Source.ProjectID, e.Local.CheckpointID)]
	if len(seed) == 0 || sumBytes(seed) != pin {
		f.Fatal("missing canonical publication")
	}
	var original Manifest
	if err := json.Unmarshal(seed, &original); err != nil {
		f.Fatal(err)
	}
	for _, p := range []string{pin, "", strings.ToUpper(pin), pin[1:], strings.Repeat("0", 64)} {
		f.Add(seed, p)
	}
	for _, edit := range [][2]string{
		{`"version":1`, `"version":2`},
		{`"version":1`, `"version":1,"version":1`},
		{`"version":1`, `"Version":1,"version":1`},
		{`"version":1`, `"extra":null,"version":1`},
		{`"mode":"none"`, `"mode":"none","m\u006fde":"none"`},
		{`"role":"memory"`, `"role":"root","role":"memory"`},
		{`"role":"state"`, `"role":"data"`},
		{`"offset":0`, `"offset":-1`},
		{`"extents":[`, `"extents":[{},`},
		{e.SuspendResultSHA256, e.LocalManifestSHA256},
	} {
		mutant := bytes.Replace(seed, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(mutant, seed) {
			f.Fatal("mutation did not match", edit[0])
		}
		f.Add(mutant, sumBytes(mutant))
	}
	for _, bad := range [][]byte{nil, seed[:len(seed)-1], append(bytes.Clone(seed), ' '), append(bytes.Clone(seed), '{', '}'), []byte(`{"version":1}`)} {
		f.Add(bad, sumBytes(bad))
	}

	f.Fuzz(func(t *testing.T, raw []byte, candidate string) {
		digest := sumBytes(raw)
		if candidate != digest {
			if got, err := DecodeManifest(raw, candidate, e); err == nil || !reflect.DeepEqual(got, Manifest{}) {
				t.Fatal("wrong pin returned a manifest")
			}
		}
		got, err := DecodeManifest(raw, digest, e)
		if err != nil {
			if bytes.Equal(raw, seed) || !reflect.DeepEqual(got, Manifest{}) {
				t.Fatal("canonical seed refused or partial manifest returned", err)
			}
			return
		}
		encoded, err := json.Marshal(got)
		if err != nil || len(raw) > snapshotexport.MaxJSONBytes || !bytes.Equal(encoded, raw) {
			t.Fatal("accepted a noncanonical manifest")
		}
		// Chunk contents are authenticated during reconstruction. The
		// header, artifact sizes, whole hashes and layout are already fixed.
		if _, err := got.pairs(e); err != nil {
			t.Fatal("invalid artifact map", err)
		}
		got.Artifacts = original.Artifacts
		if !reflect.DeepEqual(got, original) {
			t.Fatal("accepted header diverges from suspend evidence")
		}
	})
}
