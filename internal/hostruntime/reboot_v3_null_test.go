package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRebootV3NullKeysAreNotASecondSpelling (#464 review): encoding/json
// decodes an explicit null, or a zero string, for a version 3 key into the
// same zero value as an absent key. So a version 1/2 artifact that spells a
// version 3 key as null cannot be refused by validity (it is the same value).
// What must hold instead is that it is never a second spelling of anything:
// the canonical decoders (graph, journals) refuse the bytes, and the strict
// decoders (helper IPC, node agent, CP admin ingress) decode it to exactly
// the original value, with the original canonical bytes and digest, so no
// stored row, journal or hash can differ. A non-empty list is refused by the
// != nil rules (TestRebootV3ExactlyOneSpelling).
func TestRebootV3NullKeysAreNotASecondSpelling(t *testing.T) {
	g2, c2 := capturedLaneGraph(t)
	g1, c1, _ := rebootFixture()
	gc, _, _, col1, _ := rebootCollectionContract(t)
	insert := func(t *testing.T, raw []byte, before, extra string) []byte {
		t.Helper()
		s := string(raw)
		if !strings.Contains(s, before) {
			t.Fatalf("anchor %s missing", before)
		}
		return []byte(strings.Replace(s, before, extra+before, 1))
	}
	t.Run("canonical graph decoder refuses null keys", func(t *testing.T) {
		for _, g := range []RecoveryGraph{g1, g2} {
			raw, _ := json.Marshal(g)
			for _, extra := range []string{`"qualified_generations":null,`, `"undelivered_transitions":null,`} {
				if _, e := DecodeRecoveryGraph(strings.NewReader(string(insert(t, raw, `"fleet_directory":`, extra)))); e == nil {
					t.Fatalf("version %d graph with %s accepted", g.Version, extra)
				}
			}
			if _, e := DecodeRecoveryGraph(strings.NewReader(strings.Replace(string(raw), `"content_sha256":`, `"transition":null,"content_sha256":`, 1))); e == nil {
				t.Fatalf("version %d graph node with a null transition accepted", g.Version)
			}
		}
	})
	same := func(t *testing.T, name string, raw []byte, out any, original any, hash func() string, want string) {
		t.Helper()
		if e := decode(raw, out); e != nil {
			t.Fatalf("%s: strict decode refused a zero-valued key (%v)", name, e)
		}
		if hash() == "" || hash() != want {
			t.Fatalf("%s: zero-valued version 3 key changed the digest", name)
		}
		again, _ := json.Marshal(out)
		canonical, _ := json.Marshal(original)
		if string(again) != string(canonical) {
			t.Fatalf("%s: zero-valued version 3 key survived re-encoding", name)
		}
	}
	for _, c := range []RebootRetirementCommand{c1, c2} {
		g := g1
		if c.Version == 2 {
			g = g2
		}
		raw, _ := json.Marshal(c)
		raw = insert(t, raw, `"fence_sha256":`, `"undelivered_operation_ids":null,`)
		raw = insert(t, raw, `"graph_sha256":`, `"old_generations":null,"old_generations_sha256":"",`)
		var out RebootRetirementCommand
		same(t, "retirement command", raw, &out, c, func() string { return out.SHA256For(g) }, c.SHA256For(g))
	}
	raw, _ := json.Marshal(col1)
	raw = insert(t, raw, `"storage_loss_acknowledged":`, `"cleaned_transition":null,`)
	var out RebootCollectionCommand
	same(t, "collection command", raw, &out, col1, func() string { return out.SHA256For(gc) }, col1.SHA256For(gc))
}
