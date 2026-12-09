package machines

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The control-plane-only reboot artifacts (fence, ownership closure) keep
// their version 1 bytes and fence hash when the version 2 fence and closure
// fields are added (docs/design/multi-generation-reboot-contract.md §5.2).
// testdata/reboot-v1-fence-closure.json was generated on the base revision.
const rebootV1GoldenPath = "testdata/reboot-v1-fence-closure.json"

func rebootV1GoldenArtifacts() map[string]string {
	digest := func(c string) string { return strings.Repeat(c, 64) }
	id := func(c string) string { return strings.Repeat(c, 32) }
	reservation := RebootReservationBinding{MachineID: id("a"), ProjectID: id("b"), NodeID: id("c"), VCPUs: 2, MemoryMiB: 1024, DiskMiB: 8192}
	fence := RebootFence{Version: 1, OperationID: id("d"), Epoch: 3, RegistrationSHA256: digest("e"), GraphSHA256: digest("f"), Reservation: reservation, SelectedOwnerIDs: []string{id("1")}, SelectedOperationIDs: []string{id("1"), id("2")}}
	cleaned := RebootCleanedOwnerClosure{MachineID: id("3"), ProjectID: id("b"), NodeID: id("c"), Binding: hostruntime.RebootCleanedOwnerBinding{OwnerOperationID: id("4"), CleanupOperationID: id("5"), ResultSHA256: digest("6"), RecordSHA256: digest("7")}}
	closure := RebootOwnershipClosure{Version: 1, GraphSHA256: digest("f"), OldGenerationSHA256: digest("8"), Reservations: []RebootReservationBinding{reservation}}
	withCleaned := closure
	withCleaned.Cleaned = []RebootCleanedOwnerClosure{cleaned}
	out := map[string]string{}
	for name, v := range map[string]any{"fence": fence, "closure": closure, "closure_cleaned": withCleaned} {
		raw, _ := json.Marshal(v)
		out[name] = string(raw)
	}
	out["fence_sha256"] = rebootFenceHash(fence)
	return out
}

func TestRebootV1FenceAndClosureGolden(t *testing.T) {
	artifacts := rebootV1GoldenArtifacts()
	raw, e := json.MarshalIndent(artifacts, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if os.Getenv("AGENTS_CLOUD_UPDATE_GOLDEN") == "1" {
		if e = os.MkdirAll("testdata", 0755); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(rebootV1GoldenPath, raw, 0644); e != nil {
			t.Fatal(e)
		}
	}
	golden, e := os.ReadFile(rebootV1GoldenPath)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(golden, raw) {
		t.Fatal("v1 fence or ownership closure bytes or fence hash changed")
	}
	var fence RebootFence
	d := json.NewDecoder(strings.NewReader(artifacts["fence"]))
	d.DisallowUnknownFields()
	if d.Decode(&fence) != nil || rebootFenceHash(fence) != artifacts["fence_sha256"] {
		t.Fatal("v1 fence does not round-trip to its hash")
	}
}
