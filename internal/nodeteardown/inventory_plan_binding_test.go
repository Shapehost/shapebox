package nodeteardown

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestInventoryPlanBinding(t *testing.T) {
	const ws = "/data/runtime"
	req, graph := strings.Repeat("a", 64), strings.Repeat("b", 64)
	blocked := Plan{Version: PlanVersion, Kind: PlanKind, Scope: PlanScope,
		Host:     Host{DataDir: "/data", Hostname: "lab"},
		Install:  Install{Shape: ShapeComplete, PlanDigest: strings.Repeat("e", 64)},
		CP:       CP{NodeID: "node-a", DecisionSHA256: strings.Repeat("c", 64)},
		Objects:  []Object{{Path: "/etc/example"}},
		Retained: []Retained{{Object: "account:shapebox:61002"}},
		Unattributed: []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired},
			{Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}}}
	blocked.Digest = blocked.digest()
	id := Identity{Type: "directory", Device: 1, Inode: 2, Links: 3, Mode: 0700}
	binding := inventoryPlanBinding{requestSHA256: req, graphSHA256: graph, workspace: ws,
		identity: id, blockedDigest: blocked.Digest, blockers: slices.Clone(blocked.Unattributed)}
	fresh := func() Plan {
		p := blocked
		p.Unattributed, p.Applicable = []Unattributed{}, true
		observed := id
		p.Objects = append([]Object{{Path: ws, Identity: &observed, Class: ClassRuntime,
			Disposition: DispositionRetain, State: "present",
			Evidence: "drain verifier passed; inventory reader accepted the root: request sha256 " + req + ", graph sha256 " + graph}}, blocked.Objects...)
		p.Retained = append([]Retained{{Object: ws, Reason: "runtime workspace retained until the data-retention decision (Q1)"}}, blocked.Retained...)
		p.Digest = p.digest()
		return p
	}
	p := fresh()
	if !binding.matchesPlan(p) || !reflect.DeepEqual(p, fresh()) || !reflect.DeepEqual(binding.blockers, blocked.Unattributed) {
		t.Fatal("expected a read-only match")
	}
	if binding.matchesPlan(blocked) || (inventoryPlanBinding{}).matchesPlan(p) {
		t.Fatal("missing review or blocked input matched")
	}
	p.Digest = blocked.Digest
	if binding.matchesPlan(p) {
		t.Fatal("wrong candidate digest")
	}
	for name, change := range map[string]func(*Plan){
		"request":              func(p *Plan) { p.Objects[0].Evidence = inventoryWorkspaceEvidence(graph, graph) },
		"graph":                func(p *Plan) { p.Objects[0].Evidence = inventoryWorkspaceEvidence(req, req) },
		"swapped":              func(p *Plan) { p.Objects[0].Evidence = inventoryWorkspaceEvidence(graph, req) },
		"suffix":               func(p *Plan) { p.Objects[0].Evidence += " " },
		"fallback attribution": func(p *Plan) { p.Objects[0].Attribution = AttributionDrainVerifiedRetained },
		"inode":                func(p *Plan) { p.Objects[0].Identity.Inode++ },
		"object order":         func(p *Plan) { slices.Reverse(p.Objects) },
		"retained order":       func(p *Plan) { slices.Reverse(p.Retained) },
		"missing identity":     func(p *Plan) { p.Objects[0].Identity = nil },
		"other root":           func(p *Plan) { p.Objects[0].Path += "-other" },
		"duplicate object":     func(p *Plan) { p.Objects = append(p.Objects, p.Objects[0]) },
		"missing retention":    func(p *Plan) { p.Retained = p.Retained[1:] },
		"duplicate retention":  func(p *Plan) { p.Retained = append(p.Retained, p.Retained[0]) },
		"decision":             func(p *Plan) { p.CP.DecisionSHA256 = req },
		"node":                 func(p *Plan) { p.CP.NodeID = "node-b" },
		"host":                 func(p *Plan) { p.Host.Hostname = "other" },
		"installation":         func(p *Plan) { p.Install.PlanDigest = graph },
		"action":               func(p *Plan) { p.Actions = []Action{{Object: "/other"}} },
		"unresolved":           func(p *Plan) { p.Unattributed = blocked.Unattributed },
	} {
		t.Run(name, func(t *testing.T) {
			p := fresh()
			change(&p)
			p.Digest = p.digest()
			if binding.matchesPlan(p) || p.digest() != p.Digest {
				t.Fatal("accepted changed evidence or mutated input")
			}
		})
	}
	// Even a self-consistent digest cannot authorize an unrelated blocker.
	foreign := blocked
	foreign.Unattributed = []Unattributed{{Object: ws, Reason: ReasonInventoryRefused}}
	wrong := binding
	wrong.blockers, wrong.blockedDigest = foreign.Unattributed, foreign.digest()
	if wrong.matchesPlan(fresh()) {
		t.Fatal("accepted unrelated blocker")
	}
	// Even an action present in both plans cannot target the workspace.
	for _, target := range []string{"/data", ws, ws + "/fleet"} {
		p := fresh()
		p.Actions = []Action{{Object: target}}
		p.Digest = p.digest()
		blocked.Actions = p.Actions
		binding.blockedDigest = blocked.digest()
		if binding.matchesPlan(p) {
			t.Fatal("accepted workspace action", target)
		}
	}
}
