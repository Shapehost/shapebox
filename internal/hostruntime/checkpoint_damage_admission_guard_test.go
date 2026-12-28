package hostruntime

import (
	"go/ast"
	"os"
	"strings"
	"testing"
)

// TestCheckpointDamageAdmissionCallerGuard: the damage admission (CKP-117)
// tolerates the probed capture's unreadable metadata, so only reviewed
// callers may use it. Each step may be named only by the functions listed
// for it, each exactly once.
//
// The S3 candidate read holds the same owner lock and checks the exact
// durable fence before reading both disks. It never writes a claim.
// Evidence inspection and candidate verification share one locked reader.
// Inspection requires the exact durable fence and absence of any claim.
// The separate claim writer reads the same pinned journal under the
// owner lock and can only append a hold for the completed fence.
// CKP-10 S2 review: the damage fence and its lookup are listed. The fence
// truly needs the tolerance: a manifest, missing-entry, foreign-name or
// substituted-directory checkpoint (D2, D3, D4) cannot pass the strict
// projection, so a strict fence could never fence it and its machine would
// stay held with no path; the lost-response lookup must read the same
// receipt the fence wrote. Both stay bounded: they write only the fence
// receipt in persistent-checkpoints, never the store; the re-run diagnosis
// reads under checkpoint.ReadOnlyContext; and the fence additionally requires
// an intact ownership journal in the pre-claim phase.
func TestCheckpointDamageAdmissionCallerGuard(t *testing.T) {
	const fixture = "checkpoint_damage_exchange_integration.go"
	source, err := os.ReadFile(fixture)
	if err != nil || !strings.HasPrefix(string(source), "//go:build integration\n\n") {
		t.Fatal("inspection fixture must be integration-only", err)
	}
	type site struct{ fn, recv string }
	steps := map[string][]site{
		"readDamagePublicationIn":          {{"readCheckpointDamageProjectionIn", ""}, {"cleanupDamageCurrent", ""}},
		"InspectCleanupDamage":             {{"readCleanupDamageLocked", ""}},
		"readCleanupDamageLocked":          {{"inspectCleanupDamage", "PersistentFleet"}, {"inspectGrantedCleanupDamage", "PersistentFleet"}},
		"inspectCleanupDamage":             {},
		"borrowCheckpointSourceLocked":     {{"checkpointPrelaunchManagerWith", "PersistentFleet"}, {"withCleanupDamageTarget", "PersistentFleet"}},
		"withCleanupDamageTarget":          {{"withKnownCleanupDamageTarget", "PersistentFleet"}, {"reopenCleanupHold", "PersistentFleet"}, {"reopenCleanupReport", "PersistentFleet"}},
		"withKnownCleanupDamageTarget":     {{"inspectCleanupDamage", "PersistentFleet"}, {"requestCleanupInspection", "PersistentFleet"}},
		"reopenCleanupHold":                {{"recoverCleanupProgress", "PersistentFleet"}},
		"recoverPendingCleanupReport":      {},
		"recoverCleanupProgress":           {{"recoverCleanupContinuation", "PersistentFleet"}, {"recoverPendingCleanupReport", "PersistentFleet"}},
		"recoverCleanupContinuation":       {},
		"reopenCleanupReport":              {{"recoverPendingCleanupReport", "PersistentFleet"}},
		"receiveCleanupProgress":           {{"recoverCleanupProgress", "PersistentFleet"}, {"ReceiveCleanupProgressFixture", ""}},
		"ReceiveCleanupProgressFixture":    {},
		"requestCleanupInspection":         {{"inspectGrantedCleanupDamage", "PersistentFleet"}},
		"inspectGrantedCleanupDamage":      {{"prepareCleanupReport", "PersistentFleet"}},
		"prepareCleanupReport":             {},
		"cleanupGrantRequest":              {{"prepareCleanupReport", "PersistentFleet"}, {"CleanupGrantRequestFixture", ""}},
		"cleanupReportMessage":             {{"prepareCleanupReport", "PersistentFleet"}, {"CleanupReportMessageFixture", ""}, {"decodeCleanupReport", ""}, {"inspectGrantedCleanupDamage", "PersistentFleet"}},
		"CleanupGrantRequestFixture":       {},
		"CleanupReportMessageFixture":      {},
		"InspectDamageEvidence":            {{"inspectDamageEvidence", "PersistentFleet"}},
		"inspectDamageEvidence":            {{"inspectGrantedDamageEvidence", "PersistentFleet"}},
		"inspectGrantedDamageEvidence":     {},
		"requestDamageInspection":          {{"inspectGrantedDamageEvidence", "PersistentFleet"}, {"RequestDamageInspectionFixture", ""}},
		"receiveCleanupInspection":         {{"inspectGrantedCleanupDamage", "PersistentFleet"}, {"ReceiveCleanupInspectionFixture", ""}},
		"ReceiveCleanupInspectionFixture":  {},
		"RequestDamageInspectionFixture":   {},
		"decodeDamageInspection":           {{"requestDamageInspection", "damageInspectionTarget"}},
		"checkpointDamageProbeManager":     {{"inspectPreparedDamage", "PersistentFleet"}, {"ProbeCheckpointDamage", "PersistentFleet"}, {"fenceCheckpointDamageReceipt", "PersistentFleet"}, {"LookupCheckpointDamageFence", "PersistentFleet"}, {"verifyDamageCandidate", "PersistentFleet"}, {"inspectDamageEvidence", "PersistentFleet"}},
		"readDamageFenceLocked":            {{"verifyDamageCandidate", "PersistentFleet"}, {"inspectDamageEvidence", "PersistentFleet"}},
		"readCheckpointDamageProjection":   {{"checkpointDamageProbeManager", "PersistentFleet"}, {"lookupCheckpointDamageFence", "PersistentManager"}, {"readDamageFenceLocked", "PersistentManager"}},
		"readCheckpointDamageProjectionIn": {{"readCheckpointDamageProjection", ""}, {"inspectPreparedDamage", "PersistentFleet"}, {"checkHeldDamageAt", "PersistentFleet"}, {"fleetCheckpointUsage", "PersistentFleet"}, {"claimDamageSuccessor", "PersistentFleet"}, {"fenceCheckpointDamageReceipt", "PersistentManager"}},
		"checkpointDamageTolerance":        {{"readDamagePublicationIn", ""}},
		"damageTolerated":                  {{"readCheckpointAccountingProjectionIn", ""}},
		"checkpointDamageProjectionAdmits": {{"readDamagePublicationIn", ""}},
	}
	recv := func(fn *ast.FuncDecl) string {
		if fn.Recv == nil || len(fn.Recv.List) == 0 {
			return ""
		}
		x := fn.Recv.List[0].Type
		if s, ok := x.(*ast.StarExpr); ok {
			x = s.X
		}
		if id, ok := x.(*ast.Ident); ok {
			return id.Name
		}
		return "?"
	}
	seen := map[string]map[site]int{}
	for _, h := range hostruntimeFuncs(t) {
		if (h.fn.Name.Name == "RequestDamageInspectionFixture" || h.fn.Name.Name == "ReceiveCleanupInspectionFixture" || h.fn.Name.Name == "ReceiveCleanupProgressFixture" || h.fn.Name.Name == "CleanupGrantRequestFixture" || h.fn.Name.Name == "CleanupReportMessageFixture") && h.file != fixture {
			t.Fatal("inspection fixture moved outside the guarded file")
		}
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			// A selector's name is an *ast.Ident too, so this sees calls,
			// method values and type names alike, each once.
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			name := id.Name
			want, ok := steps[name]
			if !ok {
				return true
			}
			at := site{h.fn.Name.Name, recv(h.fn)}
			listed := false
			for _, w := range want {
				listed = listed || w == at
			}
			if !listed {
				t.Errorf("%s %s references the damage admission step %s: only %v may", h.file, h.fn.Name.Name, name, want)
			}
			if seen[name] == nil {
				seen[name] = map[site]int{}
			}
			seen[name][at]++
			return true
		})
	}
	for name, want := range steps {
		for _, w := range want {
			if seen[name][w] != 1 {
				t.Errorf("damage admission step %s referenced %d times by %v, want 1 (guard is stale?)", name, seen[name][w], w)
			}
		}
	}
}
