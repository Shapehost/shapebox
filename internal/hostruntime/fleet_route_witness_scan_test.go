package hostruntime

// Source-scan guards of fleet route retention (docs/fleet-route-retention.md
// §3.6). A route is the reuse witness of its operation, so every reader that
// indexes the live route map is classified, and every class that treats
// absence as meaning (a writer, a "never routed" proof, the retained-peer
// alias count, the prelaunch alias check) must also consult the retired copy.
// A new site fails these tests until it is classified.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Classes of an index into the live route map (§1):
//
//	W  class A writer: absence means a new operation (W1-W8)
//	B  absence proves "never routed" (R3)
//	R5 prelaunch alias check
//	D  retained-peer alias count (R6)
//	C  lookup by ID; absence fails closed (R4)
//	acct accounting by owner route (R9)
//	self the retired-route reader itself
var fleetRouteIndexSites = map[string]string{
	"checkpoint_damage_cleanup_linux.go withCleanupDamageTarget c.StartOperationID":                 "C",
	"fleet_damage_accounting.go fleetCheckpointUsage source.StartOperationID":                       "C",
	"fleet_damage_accounting.go fleetCheckpointUsage resume.Identity.OperationID":                   "C",
	"checkpoint_damage_lookup_linux.go inspectPreparedDamage source.StartOperationID":               "C",
	"checkpoint_damage_lookup_linux.go inspectPreparedDamage resume.Identity.OperationID":           "C",
	"checkpoint_damage_replay_linux.go checkHeldDamageAt source.StartOperationID":                   "C",
	"checkpoint_damage_replay_linux.go checkHeldDamageAt resume.Identity.OperationID":               "C",
	"fleet_journal.go checkFleetOwnersAt id":                                                        "C",
	"fleet_damage_reservations.go damageReservationIn source.StartOperationID":                      "C",
	"checkpoint_damage_claim_linux.go claimDamageSuccessor resume.Manifest.Source.StartOperationID": "C",
	"checkpoint_damage_successor.go planDamageSuccessor id":                                         "B",
	"checkpoint_damage_successor.go planDamageSuccessor source.StartOperationID":                    "C",
	"checkpoint_damage_successor.go planDamageSuccessor resume.Identity.OperationID":                "C",
	"stop_verification_route_linux.go pinStopRouteLocked id":                                        "D", // Requires an unaliased owner, including retired routes.
	// This offline reader combines live and retired routes and rejects
	// divergent copies. Its index is never used to authorize route reuse.
	"teardown_absence_linux.go readUnpairedRoute id":                                                                     "self",
	"fleet.go StartProfile id":                                                                                           "W", // W1
	"fleet.go RestartProfile s.OperationID":                                                                              "W", // W2
	"fleet_checkpoint.go resume want.OperationID":                                                                        "W", // W3
	"checkpoint_cold_manager.go coldRecoverCheckpointReceipt id":                                                         "W", // W4
	"checkpoint_transition_launch_linux.go ExecuteTransitionResume want.OperationID":                                     "W", // W5
	"checkpoint_transition_repair_linux.go publishTransitionTerminalClaim target.OperationID":                            "W", // W6
	"persistent_snapshot_restore.go restoreSnapshot s.OperationID":                                                       "W", // W7
	"publication_import.go beginPublicationRestore s.Restore.OperationID":                                                "W", // W8
	"checkpoint_transition_launch_linux.go prepareTransitionResumeObserved q.Command.Identity.OperationID":               "B",
	"checkpoint_transition_never_linux.go prepareTransitionNeverTerminalAuthority q.Command.Resume.Identity.OperationID": "B",
	"checkpoint_abort_manager.go checkpointPrelaunchManagerWith c.Identity.OperationID":                                  "R5",
	"retained_peer_linux.go retainedPeer id":                                                                             "D",
	"fleet.go RestartProfile s.PreviousOperationID":                                                                      "C",
	"fleet.go lookup id": "C",
	"cgroup_contained_startup_linux.go retainedContainedStartupFleet id":                                             "C",
	"cgroup_contained_startup_linux.go retainedContainedStartupFleet source.DiskOwnerOperationID":                    "C",
	"checkpoint_abort_manager.go checkpointPrelaunchManagerWith c.Manifest.Source.StartOperationID":                  "C",
	"checkpoint_cold_contained_manager.go recoverCheckpointColdContainedReceipt id":                                  "C",
	"checkpoint_cold_disposal_manager.go disposeCheckpointColdReceipt id":                                            "C",
	"checkpoint_cold_launch_manager.go recoverCheckpointColdLaunchReceipt id":                                        "C",
	"checkpoint_cold_manager.go LookupCheckpointColdRecovery c.Identity.OperationID":                                 "C",
	"checkpoint_recovery_probe_manager.go ProbeCheckpointRecovery c.Identity.OperationID":                            "C",
	"checkpoint_suspend_abort.go suspendRecoveryManager src.StartOperationID":                                        "C", // CKP-105 S2/S3 probe, abort and lookup: absence is ErrProfileConflict
	"checkpoint_transition_evidence.go assembleTransitionEvidenceObserved q.Manifest.Source.StartOperationID":        "C",
	"checkpoint_transition_launch_linux.go prepareTransitionResumeObserved source.StartOperationID":                  "C",
	"checkpoint_transition_never.go transitionTerminalManagerForRepair c.Identity.OperationID":                       "C",
	"checkpoint_transition_never.go transitionTerminalManagerForRepair c.Manifest.Source.StartOperationID":           "C",
	"checkpoint_transition_probe_manager.go ProbeCheckpointTransitionRecovery c.OperationID":                         "C",
	"checkpoint_transition_repair_linux.go publishTransitionTerminalClaim c.Resume.Manifest.Source.StartOperationID": "C",
	"checkpoint_transition_terminal_session.go PrepareTransitionTerminal q.Command.Resume.Identity.OperationID":      "C",
	"persistent_snapshot_store.go Snapshot c.SourceStartOperationID":                                                 "C",
	"publication_import.go publicationImportManagerAt s.Restore.OperationID":                                         "C",
	"publication_import_abort.go AbortPublicationRestore a.Spec.Restore.OperationID":                                 "C",
	// The tenant prune's D2 and its owner checks: a pool ID without a live
	// restricted route, or a tenant whose route names another owner, is
	// kept (fails closed). K8 retires a restricted route only at T4, after
	// its pool records are gone (fleet-route-retention.md §5).
	"tenant_network_retention_linux.go pruneTenantNetworkHistoryLocked id":  "C",
	"tenant_network_retention_linux.go pruneTenantNetworkHistoryLocked tid": "C",
	"fleet_resources.go sumFleetResources owner":                            "acct",
	"fleet_route_retired.go retiredRoute owner":                             "self",
	"fleet_route_retired.go retiredRoute id":                                "self",
}

// fleetRouteWriters are the only functions that create a live route (§1.1).
// budget is false only for the repair route, which is not a new launch.
var fleetRouteWriters = map[string]struct {
	name   string
	budget bool
}{
	"fleet.go StartProfile":                                                {"W1", true},
	"fleet.go RestartProfile":                                              {"W2", true},
	"fleet_checkpoint.go resume":                                           {"W3", true},
	"checkpoint_cold_manager.go coldRecoverCheckpointReceipt":              {"W4", true},
	"checkpoint_transition_launch_linux.go ExecuteTransitionResume":        {"W5", true},
	"checkpoint_transition_repair_linux.go publishTransitionTerminalClaim": {"W6", false},
	"persistent_snapshot_restore.go restoreSnapshot":                       {"W7", true},
	"publication_import.go beginPublicationRestore":                        {"W8", true},
}

var retiredRouteWitnessCalls = map[string]bool{"refuseRetiredRouteReuse": true, "retiredRouteReplay": true, "retiredRoutesAbsent": true}

type hostruntimeFunc struct {
	file string
	fn   *ast.FuncDecl
}

func hostruntimeFuncs(t *testing.T) []hostruntimeFunc {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var out []hostruntimeFunc
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				out = append(out, hostruntimeFunc{file, fn})
			}
		}
	}
	return out
}

func scanExprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return scanExprString(v.X) + "." + v.Sel.Name
	}
	return "<expr>"
}

// calls reports the plain and method call names inside fn.
func scanCalls(fn *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			switch f := call.Fun.(type) {
			case *ast.Ident:
				out[f.Name] = true
			case *ast.SelectorExpr:
				out[f.Sel.Name] = true
			}
		}
		return true
	})
	return out
}

// routeMapNames are the identifiers in fn bound to the live route map: a
// result of f.entries() or f.entriesAt(fleet) (SEC-90 slice 5f: the routes
// read below the operation's pinned fleet directory), or a
// map[string]fleetEntry parameter.
func routeMapNames(fn *ast.FuncDecl) map[string]bool {
	names := map[string]bool{}
	if fn.Type.Params != nil {
		for _, p := range fn.Type.Params.List {
			if m, ok := p.Type.(*ast.MapType); ok {
				if v, ok := m.Value.(*ast.Ident); ok && v.Name == "fleetEntry" {
					for _, n := range p.Names {
						names[n.Name] = true
					}
				}
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "entries" && len(call.Args) == 0 || sel.Sel.Name == "entriesAt" && len(call.Args) >= 1) {
			if id, ok := as.Lhs[0].(*ast.Ident); ok {
				names[id.Name] = true
			}
		}
		return true
	})
	return names
}

func TestFleetRouteIndexSitesAreClassified(t *testing.T) {
	seen := map[string]bool{}
	for _, h := range hostruntimeFuncs(t) {
		names := routeMapNames(h.fn)
		if len(names) == 0 {
			continue
		}
		calls := scanCalls(h.fn)
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			ix, ok := n.(*ast.IndexExpr)
			if !ok {
				return true
			}
			id, ok := ix.X.(*ast.Ident)
			if !ok || !names[id.Name] {
				return true
			}
			key := h.file + " " + h.fn.Name.Name + " " + scanExprString(ix.Index)
			seen[key] = true
			class, ok := fleetRouteIndexSites[key]
			if !ok {
				t.Errorf("unclassified live route index %q: classify it in fleetRouteIndexSites (docs/fleet-route-retention.md §1)", key)
				return true
			}
			if class == "W" || class == "B" || class == "R5" || class == "D" {
				witness := false
				for c := range retiredRouteWitnessCalls {
					witness = witness || calls[c]
				}
				if !witness {
					t.Errorf("%s (class %s) never consults the retired route", key, class)
				}
			}
			return true
		})
	}
	var stale []string
	for key := range fleetRouteIndexSites {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	for _, key := range stale {
		t.Errorf("classified site %q not found (table is stale)", key)
	}
}

func TestFleetRouteWritersCheckWitnessAndBudget(t *testing.T) {
	found := map[string]bool{}
	for _, h := range hostruntimeFuncs(t) {
		key := h.file + " " + h.fn.Name.Name
		writes := false
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 1 {
				return true
			}
			// f.writeRoute publishes a route below the fleet directory
			// descriptor (SEC-90), f.writeRouteAt below the operation's
			// pinned fleet directory (SEC-90 slice 5f), and
			// f.writeImportRoute the publication import's atomic route below
			// the pinned fleet directory (SEC-90 slice 5e).
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "writeRoute" || sel.Sel.Name == "writeRouteAt" || sel.Sel.Name == "writeImportRoute") {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "f" {
					writes = true
				}
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || (id.Name != "writeExclusive" && id.Name != "publicationAdmissionWrite") {
				return true
			}
			if sel, ok := call.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "dir" {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "f" {
					writes = true
					// SEC-90: a route record is created below the fleet
					// directory descriptor (writeRoute), never by path.
					if id.Name == "writeExclusive" && !strings.HasSuffix(h.file, "_test.go") {
						t.Errorf("%s %s writes a route by path: use f.writeRoute (SEC-90)", h.file, h.fn.Name.Name)
					}
				}
			}
			return true
		})
		if !writes {
			continue
		}
		found[key] = true
		w, ok := fleetRouteWriters[key]
		if !ok {
			t.Errorf("unlisted route writer %s: list it as W1-W8 (docs/fleet-route-retention.md §1.1)", key)
			continue
		}
		calls := scanCalls(h.fn)
		if !calls["routeIdentityAt"] {
			t.Errorf("%s (%s) writes a route without checking damage reservations", key, w.name)
		}
		if !calls["refuseRetiredRouteReuse"] && !calls["retiredRouteReplay"] {
			t.Errorf("%s (%s) writes a route without consulting the retired route", key, w.name)
		}
		if calls["rootHistoryAdmission"] != w.budget {
			t.Errorf("%s (%s): root history budget call %v, want %v", key, w.name, calls["rootHistoryAdmission"], w.budget)
		}
	}
	for key, w := range fleetRouteWriters {
		if !found[key] {
			t.Errorf("writer %s (%s) not found (table is stale)", key, w.name)
		}
	}
}

// TestRebootRoutePathLiteralsAreListed: every inventory, graph and
// collection site that spells a live route path is listed. Edges to an
// operation's route use routePath, so a retired route node (T2) is the edge's
// target; only these sites may name the live path itself.
func TestRebootRoutePathLiteralsAreListed(t *testing.T) {
	allowed := map[string]int{
		// The live route record loop and the owner route's own hash.
		"reboot_inventory_linux.go inspectRecoveryInventoryWithStamp": 2,
		// routePath's default and the T1 twin and its edge.
		"reboot_inventory_retired_routes_linux.go routePath":            1,
		"reboot_inventory_retired_routes_linux.go consumeRetiredRoutes": 2,
		"reboot_retirement.go liveRouteNodePath":                        1,
	}
	got := map[string]int{}
	for _, h := range hostruntimeFuncs(t) {
		if !strings.HasPrefix(h.file, "reboot_inventory") && !strings.HasPrefix(h.file, "reboot_retirement") && !strings.HasPrefix(h.file, "reboot_collection") {
			continue
		}
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			b, ok := n.(*ast.BinaryExpr)
			if !ok || b.Op != token.ADD {
				return true
			}
			last, ok := b.Y.(*ast.BasicLit)
			if !ok || last.Value != `".json"` {
				return true
			}
			first := b.X
			for {
				inner, ok := first.(*ast.BinaryExpr)
				if !ok || inner.Op != token.ADD {
					break
				}
				first = inner.X
			}
			if lit, ok := first.(*ast.BasicLit); ok && lit.Value == `"fleet/"` {
				// "fleet/" + id + ".json": exactly three operands.
				if inner, ok := b.X.(*ast.BinaryExpr); ok && inner.X == first {
					got[h.file+" "+h.fn.Name.Name]++
				}
			}
			return true
		})
	}
	for key, n := range got {
		if allowed[key] != n {
			t.Errorf("%s spells the live route path %d times, %d listed: use routePath or list it", key, n, allowed[key])
		}
	}
	for key, n := range allowed {
		if got[key] != n {
			t.Errorf("listed route path site %s: %d found, %d listed (stale)", key, got[key], n)
		}
	}
}

// TestFleetRouteRetirementHasNoProductCaller: this release retires nothing
// (docs/fleet-route-retention.md §6). The steps are reachable only from tests
// until the next release adds victim selection and the renewal pass.
func TestFleetRouteRetirementHasNoProductCaller(t *testing.T) {
	// Each step may be named only by the step that runs it; any other
	// reference, a call or a function value, in any non-test file (also in
	// fleet_route_retire_linux.go itself) is a product path to it.
	steps := map[string]string{
		"retireFleetRoutes":      "",
		"retireFleetRouteCopies": "retireFleetRoutes",
		"linkRetiredRouteCopy":   "retireFleetRouteCopies",
	}
	declared := map[string]bool{}
	for _, h := range hostruntimeFuncs(t) {
		if _, ok := steps[h.fn.Name.Name]; ok && h.fn.Recv == nil {
			if h.file != "fleet_route_retire_linux.go" {
				t.Errorf("retirement step %s declared in %s", h.fn.Name.Name, h.file)
			}
			declared[h.fn.Name.Name] = true
		}
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			var name string
			switch v := n.(type) {
			case *ast.Ident:
				name = v.Name
			case *ast.SelectorExpr:
				name = v.Sel.Name
			default:
				return true
			}
			if caller, ok := steps[name]; ok && (caller == "" || h.fn.Name.Name != caller || h.fn.Recv != nil) {
				t.Errorf("%s %s references the route retirement step %s: release N retires nothing", h.file, h.fn.Name.Name, name)
			}
			return true
		})
	}
	for name := range steps {
		if !declared[name] {
			t.Errorf("retirement step %s not found (guard is stale)", name)
		}
	}
	// Package-level declarations (var hooks, tables) cannot hold a step.
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				ast.Inspect(g, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok {
						if _, step := steps[id.Name]; step {
							t.Errorf("%s: package-level reference to the route retirement step %s", file, id.Name)
						}
					}
					return true
				})
			}
		}
	}
}

// No ordinary route scan can provide its own exception for a held
// workspace. Count constructors as well as calls to the staged reader.
func damageStageSites(n ast.Node) (calls, constructors int) {
	ast.Inspect(n, func(node ast.Node) bool {
		switch v := node.(type) {
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "entriesAt" && len(v.Args) > 1 {
				calls++
			}
		case *ast.CompositeLit:
			if id, ok := v.Type.(*ast.Ident); ok && id.Name == "damageFleetStage" {
				constructors++
			}
		}
		return true
	})
	return
}

func TestDamageFleetStageCallerGuard(t *testing.T) {
	snippet, err := parser.ParseExpr("f.entriesAt(dir, &damageFleetStage{})")
	if err != nil {
		t.Fatal(err)
	}
	if calls, literals := damageStageSites(snippet); calls != 1 || literals != 1 {
		t.Fatal("missed staged route reader")
	}
	want := map[string]string{
		"checkpoint_damage_lookup_linux.go": "inspectPreparedDamage",
		"checkpoint_damage_replay_linux.go": "checkHeldDamageAt",
	}
	for _, h := range hostruntimeFuncs(t) {
		calls, literals := damageStageSites(h.fn.Body)
		if calls == 0 && literals == 0 {
			continue
		}
		if want[h.file] != h.fn.Name.Name || calls != 1 || literals != 1 || h.fn.Recv == nil {
			t.Errorf("unexpected staged route reader in %s %s", h.file, h.fn.Name.Name)
			continue
		}
		ptr, ok := h.fn.Recv.List[0].Type.(*ast.StarExpr)
		if !ok || scanExprString(ptr.X) != "PersistentFleet" {
			t.Errorf("unexpected staged route receiver in %s %s", h.file, h.fn.Name.Name)
		}
		retired := 0
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && scanExprString(call.Fun) == "f.refuseRetiredRouteReuse" {
				retired++
			}
			return true
		})
		if retired != 1 {
			t.Errorf("%s checked retired route reuse %d times, want 1", h.fn.Name.Name, retired)
		}
		delete(want, h.file)
	}
	for file, name := range want {
		t.Errorf("missing staged route check in %s %s", file, name)
	}
}
