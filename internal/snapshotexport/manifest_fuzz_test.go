package snapshotexport

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// fuzzDuplicateKeys reports whether any object in raw repeats a member name,
// comparing names case-insensitively as encoding/json matches them.
func fuzzDuplicateKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() bool
	walk = func() bool {
		tok, e := d.Token()
		if e != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return false
				}
				name := strings.ToLower(k.(string))
				if seen[name] {
					return true
				}
				seen[name] = true
				if walk() {
					return true
				}
			}
			d.Token()
		case json.Delim('['):
			for d.More() {
				if walk() {
					return true
				}
			}
			d.Token()
		}
		return false
	}
	return walk()
}

// FuzzDecode feeds publication manifests read from object storage (written by
// a node, stored by a less-trusted bucket) to the export manifest decoder,
// which claims to refuse duplicate keys, unknown fields, trailing values and
// deep nesting before decoding. An accepted manifest has no duplicate member
// even under case folding, validates, round-trips to the same canonical
// bytes, and refuses an injected duplicate member.
func FuzzDecode(f *testing.F) {
	m := testManifest()
	raw, _ := m.Canonical()
	f.Add(raw)
	indented, _ := json.MarshalIndent(m, "", " ")
	f.Add(indented)
	f.Add(append([]byte(`{"version":1,`), raw[1:]...))
	f.Add([]byte(`[[[[[[[[[[[]]]]]]]]]]]`))
	f.Add(append(append([]byte{}, raw...), []byte(` {}`)...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := Decode(bytes.NewReader(raw))
		if err != nil {
			return
		}
		if len(raw) > MaxJSONBytes {
			t.Fatal("accepted a manifest above the bound")
		}
		if fuzzDuplicateKeys(raw) {
			t.Fatalf("accepted duplicate members: %s", raw)
		}
		if got.Validate() != nil {
			t.Fatal("accepted an invalid manifest")
		}
		canonical, e := got.Canonical()
		if e != nil {
			t.Fatal(e)
		}
		again, e := Decode(bytes.NewReader(canonical))
		if e != nil {
			t.Fatal("canonical manifest refused")
		}
		if c2, _ := again.Canonical(); !bytes.Equal(c2, canonical) {
			t.Fatal("canonical manifest does not round trip")
		}
		trimmed := bytes.TrimLeft(raw, " \t\r\n")
		for _, member := range []string{`"version":1,`, `"Version":1,`, `"format":"x",`} {
			dup := append(append([]byte("{"), member...), trimmed[1:]...)
			if _, e := Decode(bytes.NewReader(dup)); e == nil {
				t.Fatalf("duplicate member %s accepted", member)
			}
		}
		if _, e := Decode(io.MultiReader(bytes.NewReader(raw), strings.NewReader(" 1"))); e == nil && len(raw)+2 <= MaxJSONBytes {
			t.Fatal("trailing value accepted")
		}
	})
}
