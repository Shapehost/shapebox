package cprecovery

import (
	"encoding/json"
	"testing"
)

func TestInventorySequenceBounds(t *testing.T) {
	// PostgreSQL sequence definitions use bigint. A restored sequence can
	// have the right current value but a different next step or limit.
	base := Inventory{
		Catalog:   json.RawMessage(`{"sequences":[{"name":"seq","seqmax":9223372036854775807,"seqmin":-9223372036854775808,"seqincrement":9007199254740992}]}`),
		Sequences: []SequenceState{{Name: "seq", LastValue: 1, IsCalled: true}},
	}
	for name, definition := range map[string]string{
		"maximum":   `{"name":"seq","seqmax":9223372036854775806,"seqmin":-9223372036854775808,"seqincrement":9007199254740992}`,
		"minimum":   `{"name":"seq","seqmax":9223372036854775807,"seqmin":-9223372036854775807,"seqincrement":9007199254740992}`,
		"increment": `{"name":"seq","seqmax":9223372036854775807,"seqmin":-9223372036854775808,"seqincrement":9007199254740993}`,
	} {
		t.Run(name, func(t *testing.T) {
			got := base
			got.Catalog = json.RawMessage(`{"sequences":[` + definition + `]}`)
			if err := compareInventory(base, got); err == nil || err.Error() != "catalog definitions differ" {
				t.Fatalf("expected catalog mismatch, got %v", err)
			}
		})
	}
	got := base
	got.Catalog = json.RawMessage(` {"sequences": [{"seqincrement": 9007199254740992, "seqmin": -9223372036854775808, "seqmax": 9223372036854775807, "name": "seq"}]} `)
	if err := compareInventory(base, got); err != nil {
		t.Fatalf("equivalent catalog formatting: %v", err)
	}
	got.Catalog = append(got.Catalog, []byte(`{}`)...)
	if err := compareInventory(base, got); err == nil {
		t.Fatal("accepted multiple catalog documents")
	}
}
