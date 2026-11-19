package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// The version 1 and version 2 reboot artifacts must stay byte-for-byte and
// hash-for-hash unchanged when the version 3 types are added
// (docs/design/multi-generation-reboot-contract.md §3 G5, §5.2, §7 step 2).
// testdata/reboot-v1-v2-encodings.json was generated on the base revision,
// before any version 3 field existed. Regenerate it with
// AGENTS_CLOUD_UPDATE_GOLDEN=1 only for a deliberate v1/v2 wire change,
// which the reboot contract forbids.
const rebootV1V2GoldenPath = "testdata/reboot-v1-v2-encodings.json"

type rebootGoldenEntry struct {
	JSON   string `json:"json"`
	SHA256 string `json:"sha256"`
}

// rebootV1V2Artifacts builds every v1/v2 reboot wire and journal artifact
// from the existing deterministic fixtures. Each entry pairs the canonical
// encoding with the artifact's own domain-separated hash.
func rebootV1V2Artifacts(t *testing.T) map[string]rebootGoldenEntry {
	t.Helper()
	out := map[string]rebootGoldenEntry{}
	add := func(name string, value any, hash string) {
		raw, e := json.Marshal(value)
		if e != nil || hash == "" {
			t.Fatalf("%s: golden fixture invalid (%v)", name, e)
		}
		out[name] = rebootGoldenEntry{JSON: string(raw), SHA256: hash}
	}

	// Version 1: fleet-base registration, graph, retirement and collection.
	g1, c1, r1 := rebootFixture()
	add("v1/graph", g1, g1.SHA256())
	add("v1/registration", c1.Registration, c1.Registration.SHA256())
	add("v1/retirement_command", c1, c1.SHA256For(g1))
	add("v1/retirement_command_graph_free", c1, RebootRetirementCommandSHA256(c1))
	add("v1/retirement_journal", rebootGoldenIntent(c1, g1), c1.RetirementJournalSHA256For(g1))
	add("v1/retirement_result", r1, RebootRetirementResultSHA256(r1))
	add("v1/inventory_request", recoveryInventoryFromCommand(c1, g1), rebootHash("golden-inventory-request", recoveryInventoryFromCommand(c1, g1)))

	gc, _, _, col1, colResult := rebootCollectionContract(t)
	add("v1/collection_command", col1, col1.SHA256For(gc))
	add("v1/collection_owner_subgraph", col1.SelectedOwnerIDs, RebootCollectionOwnerSubgraphSHA256(gc, col1.ProjectID, col1.MachineID))
	add("v1/collection_intent", rebootCollectionIntentFor(col1, gc, colResult.Resources), rebootHash("collection-intent", rebootCollectionIntentFor(col1, gc, colResult.Resources)))
	add("v1/collection_result", colResult, rebootHash("golden-collection-result", colResult))
	authority := RebootCollectionAuthority{Version: 1, OperationID: col1.OperationID, CommandSHA256: col1.SHA256For(gc)}
	add("v1/collection_authority", authority, authority.SHA256())
	add("v1/collection_inventory_request", recoveryInventoryForCollection(col1, gc), rebootHash("golden-inventory-request", recoveryInventoryForCollection(col1, gc)))

	// Version 2 collection: a cleaned ordinary owner (0067).
	gCleaned, col2 := rebootGoldenCleanedCollection(t)
	add("v2/cleaned_graph", gCleaned, gCleaned.SHA256())
	add("v2/cleaned_collection_command", col2, col2.SHA256For(gCleaned))

	// Version 2: qualification-lane registration, graph and retirement.
	g2, c2 := capturedLaneGraph(t)
	add("v2/graph", g2, g2.SHA256())
	add("v2/registration", c2.Registration, c2.Registration.SHA256())
	add("v2/retirement_command", c2, c2.SHA256For(g2))
	add("v2/retirement_journal", rebootGoldenIntent(c2, g2), c2.RetirementJournalSHA256For(g2))
	result2 := RebootRetirementResult{Version: 2, CommandSHA256: c2.SHA256For(g2), RetirementJournalSHA256: c2.RetirementJournalSHA256For(g2), CurrentGeneration: c2.Registration.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: c2.IssuedAt.Add(1e9)}
	if !result2.ValidFor(c2, g2) {
		t.Fatal("v2 golden result invalid")
	}
	add("v2/retirement_result", result2, RebootRetirementResultSHA256(result2))
	add("v2/inventory_request", recoveryInventoryFromCommand(c2, g2), rebootHash("golden-inventory-request", recoveryInventoryFromCommand(c2, g2)))
	return out
}

func rebootGoldenIntent(c RebootRetirementCommand, g RecoveryGraph) any {
	return struct {
		Version       int                     `json:"version"`
		Command       RebootRetirementCommand `json:"command"`
		CommandSHA256 string                  `json:"command_sha256"`
		GraphSHA256   string                  `json:"graph_sha256"`
	}{1, c, c.SHA256For(g), g.SHA256()}
}

// rebootGoldenCleanedCollection mirrors TestRebootCleanedCollectionCommandBindsCleanup.
func rebootGoldenCleanedCollection(t *testing.T) (RecoveryGraph, RebootCollectionCommand) {
	t.Helper()
	g, _, _, v1, _ := rebootCollectionContract(t)
	owner := g.Owners[0].OwnerOperationID
	cleanup := strings.Repeat("1f", 16)
	record := strings.Repeat("ab", 32)
	g.Nodes = append(append([]RecoveryGraphNode(nil), g.Nodes...), RecoveryGraphNode{Kind: "result", OwnerOperationID: owner, Path: RebootCleanedOwnerRecordPath(owner, cleanup), Identity: ObjectIdentity{1, 777}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: record})
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	fresh := v1.Registration
	fresh.GraphSHA256 = g.SHA256()
	binding := RebootCleanedOwnerBinding{OwnerOperationID: owner, CleanupOperationID: cleanup, ResultSHA256: strings.Repeat("cd", 32), RecordSHA256: record}
	c := RebootCollectionCommand{Version: 2, OperationID: v1.OperationID, ProjectID: v1.ProjectID, MachineID: v1.MachineID, SelectedOwnerIDs: v1.SelectedOwnerIDs, SelectedOperationIDs: v1.SelectedOperationIDs, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, v1.ProjectID, v1.MachineID), Registration: fresh, RegistrationSHA256: fresh.SHA256(), Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: v1.IssuedAt, StorageLossAcknowledged: true, CleanedOwner: &binding}
	if !c.ValidFor(g) {
		t.Fatal("v2 cleaned golden fixture invalid")
	}
	return g, c
}

// TestRebootV1V2EncodingsGolden proves that the canonical bytes and hashes of
// every v1/v2 artifact are those of the base revision, and that each graph
// still round-trips through the strict canonical decoder.
func TestRebootV1V2EncodingsGolden(t *testing.T) {
	artifacts := rebootV1V2Artifacts(t)
	raw, e := json.MarshalIndent(artifacts, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if os.Getenv("AGENTS_CLOUD_UPDATE_GOLDEN") == "1" {
		if e = os.WriteFile(rebootV1V2GoldenPath, raw, 0644); e != nil {
			t.Fatal(e)
		}
	}
	golden, e := os.ReadFile(rebootV1V2GoldenPath)
	if e != nil {
		t.Fatal(e)
	}
	var pinned map[string]rebootGoldenEntry
	if e = decode(golden, &pinned); e != nil {
		t.Fatal(e)
	}
	if len(pinned) != len(artifacts) {
		t.Fatalf("golden has %d artifacts, fixtures build %d", len(pinned), len(artifacts))
	}
	for name, want := range pinned {
		got, ok := artifacts[name]
		if !ok || got.JSON != want.JSON || got.SHA256 != want.SHA256 {
			t.Errorf("%s: v1/v2 canonical bytes or hash changed", name)
		}
	}
	if !bytes.Equal(golden, raw) {
		t.Error("golden file is not the canonical rendering of the fixtures")
	}
	for _, name := range []string{"v1/graph", "v2/graph", "v2/cleaned_graph"} {
		g, e := DecodeRecoveryGraph(strings.NewReader(pinned[name].JSON))
		if e != nil || g.SHA256() != pinned[name].SHA256 {
			t.Errorf("%s: pinned bytes no longer decode canonically (%v)", name, e)
		}
		again, _ := json.Marshal(g)
		if string(again) != pinned[name].JSON {
			t.Errorf("%s: decode/encode round trip changed bytes", name)
		}
	}
	for _, name := range []string{"v1/registration", "v2/registration"} {
		var r RecoveryRootRegistration
		if e := decode([]byte(pinned[name].JSON), &r); e != nil || r.SHA256() != pinned[name].SHA256 {
			t.Errorf("%s: pinned registration no longer decodes strictly to its hash (%v)", name, e)
		}
		again, _ := json.Marshal(r)
		if string(again) != pinned[name].JSON {
			t.Errorf("%s: decode/encode round trip changed bytes", name)
		}
	}
}
