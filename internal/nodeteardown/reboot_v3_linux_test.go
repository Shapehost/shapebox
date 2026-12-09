//go:build linux

package nodeteardown

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootV3Request builds the version 3 inventory request that a v3-capable
// writer would hand this planner (multi-generation reboot contract §4.6,
// §5.2). It takes the old-boot generation set and root from the
// hostruntime version 3 golden, and the workspace from the fixture.
func rebootV3Request(t *testing.T, workspace string) hostruntime.RecoveryInventoryRequest {
	t.Helper()
	raw, err := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Registration hostruntime.RecoveryRootRegistration `json:"registration"`
	}
	if err = json.Unmarshal(raw, &golden); err != nil || golden.Registration.Version != hostruntime.RebootRegistrationVersion3 || len(golden.Registration.OldGenerations) < hostruntime.MinRebootGenerationSet {
		t.Fatal("version 3 golden", err)
	}
	r := golden.Registration
	return hostruntime.RecoveryInventoryRequest{
		Version:                 hostruntime.RebootRegistrationVersion3,
		GenerationWorkspaceRole: r.GenerationWorkspaceRole,
		NodeID:                  r.NodeID,
		Root:                    r.Root,
		FleetProfile:            hostruntime.Profile{Version: 1, Workspace: workspace, CgroupRoot: hostruntime.DelegatedCgroupRoot},
		OldGeneration:           r.OldGeneration,
		Owners:                  []hostruntime.RecoveryOwnerClaim{{OwnerOperationID: strings.Repeat("a", 32), ProjectID: "project", MachineID: "machine"}},
		OldGenerations:          r.OldGenerations,
	}
}

// strictRequest round-trips a request through the exact decoding shapebox
// teardown applies to the operator's request file (cmd/shapebox/teardown.go:
// DisallowUnknownFields and a single value), so the planner sees what a
// request file from another tool version decodes to.
func strictRequest(t *testing.T, q hostruntime.RecoveryInventoryRequest) hostruntime.RecoveryInventoryRequest {
	t.Helper()
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var out hostruntime.RecoveryInventoryRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(&struct{}{}) != io.EOF {
		t.Fatal("request file does not decode strictly")
	}
	return out
}

// TestPlanRefusesVersion3InventoryRequestTyped is the teardown planner's row
// of the step 2 gate table (design §7 step 2: version 3 refused at every
// entry point). The planner (CKP-02 T2) became an inventory entry point
// after the step 2 gates landed. It runs the real reader, so the refusal
// is the reader's own gate, and the planner must keep its typed reason
// instead of the generic inventory_refused. Version skew: the request is a
// file another tool may have written, so it goes through shapebox's strict
// decoding first. A version 2 request on the same fixture never reaches
// the version 3 reason.
func TestPlanRefusesVersion3InventoryRequestTyped(t *testing.T) {
	ws := fxData + "/runtime"
	owner := strings.Repeat("a", 32)
	v3 := rebootV3Request(t, ws)
	v2 := v3
	v2.Version, v2.OldGenerations = 2, nil
	v2Smuggled := v2
	v2Smuggled.OldGenerations = v3.OldGenerations
	cases := map[string]struct {
		request hostruntime.RecoveryInventoryRequest
		reason  string
	}{
		"version 3 request":                 {v3, hostruntime.RebootRefusalV3Unsupported},
		"version 3 request without a set":   {func() hostruntime.RecoveryInventoryRequest { q := v3; q.OldGenerations = nil; return q }(), hostruntime.RebootRefusalV3Unsupported},
		"version 2 request":                 {v2, ReasonInventoryRefused},
		"version 2 request with a v3 field": {v2Smuggled, ReasonInventoryRefused},
		"version 1 request with a v3 field": {func() hostruntime.RecoveryInventoryRequest {
			q := v2Smuggled
			q.Version, q.GenerationWorkspaceRole = 1, ""
			return q
		}(), ReasonInventoryRefused},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{workspace: true})
			f.intent()
			f.mkdir(ws, 0700, 0, 0)
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/persistent", 0700, 0, 0)
			q := strictRequest(t, c.request)
			f.env.InventoryRequest, f.env.InventoryRequestSHA256 = &q, strings.Repeat("c", 64)
			f.env.Inventory = hostruntime.InspectRecoveryInventory
			p := f.mustBuild()
			if p.Applicable || !hasUnattributed(p, ws, c.reason) {
				t.Fatalf("want %s %s, got %+v", ws, c.reason, p.Unattributed)
			}
			if c.reason != hostruntime.RebootRefusalV3Unsupported && hasUnattributed(p, ws, hostruntime.RebootRefusalV3Unsupported) {
				t.Fatal("a version 1 or 2 request reported the version 3 refusal")
			}
			if _, ok := objectOf(p, ws); ok {
				t.Fatal("refused workspace attributed")
			}
		})
	}
}
