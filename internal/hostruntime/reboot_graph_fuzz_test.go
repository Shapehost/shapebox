package hostruntime

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// FuzzDecodeRecoveryGraph feeds node-supplied reboot recovery graphs to the
// canonical decoder used by the helper and by the control plane's reboot
// registration path. The graph is authenticated by its SHA-256, so the
// decoder must accept exactly one spelling: an accepted graph re-encodes to
// the identical bytes, is well formed, decodes again to the same value, and
// any duplicate or case-folded duplicate member makes it invalid.
func FuzzDecodeRecoveryGraph(f *testing.F) {
	g, _, _ := rebootFixture()
	raw, _ := json.Marshal(g)
	f.Add(raw)
	g.Nodes = g.Nodes[:1]
	raw, _ = json.Marshal(g)
	f.Add(raw)
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`{"version":3}`))
	f.Add(append([]byte(`{"version":1,`), raw[1:]...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := DecodeRecoveryGraph(bytes.NewReader(raw))
		if len(raw) > MaxRebootContractBytes && err == nil {
			t.Fatal("accepted a graph above the bound")
		}
		if err != nil {
			if !reflect.DeepEqual(got, RecoveryGraph{}) {
				t.Fatal("refused graph returned partial content")
			}
			return
		}
		canonical, e := json.Marshal(got)
		if e != nil || !bytes.Equal(canonical, raw) {
			t.Fatal("accepted a non-canonical spelling")
		}
		if !got.Valid() {
			t.Fatal("accepted an invalid graph")
		}
		again, e := DecodeRecoveryGraph(bytes.NewReader(canonical))
		if e != nil || again.SHA256() != got.SHA256() {
			t.Fatal("canonical graph does not round trip")
		}
		for _, member := range []string{`"version":1,`, `"Version":1,`, `"VERSION": 1,`} {
			dup := append(append([]byte("{"), member...), raw[1:]...)
			if _, e := DecodeRecoveryGraph(bytes.NewReader(dup)); e == nil {
				t.Fatalf("duplicate member %s accepted", member)
			}
		}
	})
}
