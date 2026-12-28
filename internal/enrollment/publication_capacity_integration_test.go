//go:build integration

package enrollment

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestPublicationStorageFullHeartbeatInventory(t *testing.T) {
	s, _, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	const key = "publication_storage_full_total"
	report := func(sequence int64, raw string) error {
		t.Helper()
		_, err := s.Heartbeat(ctx, cert, sequence, []byte(`{"publication_storage_full_total":`+raw+`}`))
		return err
	}
	check := func(sequence int64, want string) {
		t.Helper()
		nodes, err := s.List(ctx, "admin")
		if err != nil || len(nodes) != 1 || nodes[0].ID != identity.NodeID || nodes[0].Sequence != sequence {
			t.Fatalf("unexpected inventory at sequence %d: %+v %v", sequence, nodes, err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(nodes[0].Capabilities, &fields); err != nil {
			t.Fatal(err)
		}
		if got := string(fields[key]); got != want {
			t.Fatalf("sequence %d reported %q, want %q", sequence, got, want)
		}
	}
	const maximum = "18446744073709551615"
	if err := report(1, maximum); err != nil {
		t.Fatal(err)
	}
	check(1, maximum)
	for _, raw := range []string{"null", `"1"`, "-1", "18446744073709551616", "1.5", "true"} {
		if err := report(2, raw); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid counter %s returned %v", raw, err)
		}
		check(1, maximum)
	}
	// A process restart can reset this advisory counter. Legacy nodes omit it.
	if err := report(2, "0"); err != nil {
		t.Fatal(err)
	}
	check(2, "0")
	if _, err := s.Heartbeat(ctx, cert, 3, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	check(3, "")
}
