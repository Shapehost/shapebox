//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Linux only, like reboot_v1v2_golden_test.go: the version 2 cleaned
// collection inventory request comes from recoveryInventoryForCollection
// (reboot_collection_linux.go).

// The #464 review extends the base-revision v1/v2 golden
// (reboot_v1v2_golden_test.go) to the encodings it did not reach: a graph
// node that carries a checkpoint manifest (the node struct gained a field
// right after Manifest), the receipt and execution envelopes that embed a
// command and graph on the wire, and the version 2 cleaned collection's
// intent and inventory request. testdata/reboot-v1-v2-wire-encodings.json
// was generated on 05eda7ef (the base revision plus the original golden
// test, before any version 3 field existed).
const rebootV1V2WireGoldenPath = "testdata/reboot-v1-v2-wire-encodings.json"

func rebootV1V2WireArtifacts(t *testing.T) map[string]rebootGoldenEntry {
	t.Helper()
	out := map[string]rebootGoldenEntry{}
	add := func(name string, value any, hash string) {
		raw, e := json.Marshal(value)
		if e != nil || hash == "" {
			t.Fatalf("%s: golden fixture invalid (%v)", name, e)
		}
		out[name] = rebootGoldenEntry{JSON: string(raw), SHA256: hash}
	}

	// A v1 graph whose node carries a checkpoint manifest, and the command
	// bound to it (TestRebootManifestUsesExistingCheckpointValidation).
	g, c, _ := rebootFixture()
	_, m, _ := checkpointCommandFixture()
	m.Source.ProfileSHA256 = g.Owners[0].ProfileSHA256
	m.Source.NodeID = "lab-node"
	m.Source.ProjectID = c.ProjectID
	m.Source.MachineID = c.MachineID
	m.Compatibility.HostBootID = c.Registration.OldGeneration.BootID
	g.Nodes[1].Kind = "manifest"
	g.Nodes[1].Manifest = &m
	c.Registration.NodeID = m.Source.NodeID
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if !c.ValidFor(g) {
		t.Fatal("v1 manifest golden fixture invalid")
	}
	add("v1/manifest_graph", g, g.SHA256())
	add("v1/manifest_retirement_command", c, c.SHA256For(g))

	// Wire envelopes that embed a command and its graph.
	g1, c1, r1 := rebootFixture()
	receipt := RebootRetirementReceipt{Command: c1, Graph: g1, Result: r1}
	if !receipt.Valid() {
		t.Fatal("v1 receipt golden fixture invalid")
	}
	add("v1/retirement_receipt", receipt, rebootHash("golden-retirement-receipt", receipt))
	execution := RebootRetirementExecution{Command: c1, Graph: g1}
	add("v1/retirement_execution", execution, rebootHash("golden-retirement-execution", execution))
	g2, c2 := capturedLaneGraph(t)
	execution2 := RebootRetirementExecution{Command: c2, Graph: g2}
	add("v2/retirement_execution", execution2, rebootHash("golden-retirement-execution", execution2))

	gc, _, _, col1, colResult := rebootCollectionContract(t)
	authority := RebootCollectionAuthority{Version: 1, OperationID: col1.OperationID, CommandSHA256: col1.SHA256For(gc)}
	collection := RebootCollectionExecution{Command: col1, Graph: gc, Authority: authority}
	add("v1/collection_execution", collection, rebootHash("golden-collection-execution", collection))

	// Version 2 cleaned collection: execution envelope, intent and inventory.
	gCleaned, col2 := rebootGoldenCleanedCollection(t)
	authority2 := RebootCollectionAuthority{Version: 1, OperationID: col2.OperationID, CommandSHA256: col2.SHA256For(gCleaned)}
	cleaned := RebootCollectionExecution{Command: col2, Graph: gCleaned, Authority: authority2}
	add("v2/cleaned_collection_execution", cleaned, rebootHash("golden-collection-execution", cleaned))
	intent := rebootCollectionIntentFor(col2, gCleaned, colResult.Resources)
	add("v2/cleaned_collection_intent", intent, rebootHash("collection-intent", intent))
	inventory := recoveryInventoryForCollection(col2, gCleaned)
	add("v2/cleaned_collection_inventory_request", inventory, rebootHash("golden-inventory-request", inventory))
	return out
}

// TestRebootV1V2WireEncodingsGolden pins the base-revision bytes and hashes of
// the artifacts above. The manifest graph also round-trips through the strict
// canonical decoder.
func TestRebootV1V2WireEncodingsGolden(t *testing.T) {
	artifacts := rebootV1V2WireArtifacts(t)
	raw, e := json.MarshalIndent(artifacts, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if os.Getenv("AGENTS_CLOUD_UPDATE_GOLDEN") == "1" {
		if e = os.WriteFile(rebootV1V2WireGoldenPath, raw, 0644); e != nil {
			t.Fatal(e)
		}
	}
	golden, e := os.ReadFile(rebootV1V2WireGoldenPath)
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
	g, e := DecodeRecoveryGraph(strings.NewReader(pinned["v1/manifest_graph"].JSON))
	if e != nil || g.SHA256() != pinned["v1/manifest_graph"].SHA256 {
		t.Fatalf("pinned manifest graph no longer decodes canonically (%v)", e)
	}
	if again, _ := json.Marshal(g); string(again) != pinned["v1/manifest_graph"].JSON {
		t.Error("manifest graph decode/encode round trip changed bytes")
	}
}
