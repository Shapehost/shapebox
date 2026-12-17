package hostruntime

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Source-scan guards for tenant network pool retention (design §3.6).

// tenantPoolReaders lists every non-test function in the module that reads
// the shared network pool (readPool, readPoolRecords, readPoolRecordBytes,
// readPoolRecordBytesAt)
// or names its directory ("persistent-network"), with its reader class from
// the design's §1 table. A new reader fails the guard until it is classified
// here: like #557, a reader outside the fleet lock must take the pool lock,
// and every reader must accept each T0-T4 state the tenant prune leaves.
var tenantPoolReaders = map[string]string{
	"internal/hostruntime/stop_verification_resources_linux.go:persistentSession.stopResourcesAbsent":                       "R11-like stop verification under pool lock; requires the original released claim and refuses missing or pruned history",
	"internal/hostruntime/network_pool_linux.go:createPoolBeneath":                                                          "R1 pool directory primitive for the writer (writePool, through createPoolJournal): created and opened by descriptor beneath the pinned workspace (SEC-90)",
	"internal/hostruntime/network_pool_linux.go:openPoolBeneath":                                                            "R1 pool directory primitive (createPoolJournal for writePool, openPoolJournal for readPoolRecordBytes): opens and checks the pool directory below the pinned workspace descriptor (SEC-86, SEC-90)",
	"internal/hostruntime/network_pool_linux.go:readPool":                                                                   "R1 readPool: midpoints through poolRetiring",
	"internal/hostruntime/network_pool_linux.go:readPoolRecords":                                                            "R1 readPoolRecords: wrapper of readPoolRecordBytes",
	"internal/hostruntime/network_pool_linux.go:readPoolRecordBytes":                                                        "R1 readPoolRecordBytes: opens the pool (openPoolJournal) and reads it through readPoolRecordBytesAt",
	"internal/hostruntime/network_pool_linux.go:PersistentNetwork.setup":                                                    "R2 setup reuse/capacity guard, plus the tombstone guard (pool lock)",
	"internal/hostruntime/network_pool_linux.go:PersistentNetwork.Close":                                                    "R4 its own unreleased entry (pool lock)",
	"internal/hostruntime/network_pool_restore_linux.go:PersistentNetwork.verifyRestoreKernel":                              "R7 live restore's own staged entry (pool lock)",
	"internal/hostruntime/network_pool_restore_linux.go:PersistentNetwork.verifyStageLocked":                                "R7 live restore's own staged entry (pool lock)",
	"internal/hostruntime/network_pool_restore_linux.go:PersistentNetwork.ActivateForRestore":                               "R7 live restore's own staged entry (pool lock)",
	"internal/hostruntime/network_pool_restore_linux.go:VerifyReleasedPersistentNetworkHistory":                             "R17 drain verifier: every allocation released (unlocked by design)",
	"internal/hostruntime/network_pool_restore_linux.go:VerifyReleasedPersistentNetworkHistoryExcept":                       "R17 drain verifier, held-claim variant (M5 r4 abandon w3pp-e4): through readPool, so R1's midpoint rule applies; every allocation released except exactly the one live active claim, which a prune never selects (D5); unlocked by design like VerifyReleasedPersistentNetworkHistory",
	"internal/hostruntime/network_pool_staged_abandon_linux.go:VerifyReleasedPersistentNetworkHistoryExceptStaged":          "R17 drain verifier, staged-claim variant (M5 r4 abandon w5ppp-i5, network_pool_staged_abandon_linux.go:66): through readPool, so R1's midpoint rule applies; every allocation released except exactly the one staged, never-activated claim (intent and staged records only), which the tenant prune keeps (tenant_network_retention_linux.go:355, tenantKeptRestore); unlocked and read-only by design like VerifyReleasedPersistentNetworkHistory",
	"internal/hostruntime/network_pool_staged_abandon_linux.go:stagedNetwork":                                               "R18-like staged-network rebuild (M5 r4 abandon w5ppp-i5): through readPool after the staged R17 verifier (network_pool_staged_abandon_linux.go:92), so R1's midpoint rule applies; reads exactly the one staged claim, which the prune keeps (tenantKeptRestore); unlocked and read-only (InspectStagedPersistentNetwork, and the plan half of the release)",
	"internal/hostruntime/network_pool_staged_abandon_linux.go:releaseStagedPersistentNetwork":                              "R4-like release of the one staged allocation (M5 r4 abandon w5ppp-i5), documented to run only with the helper stopped (network_pool_staged_abandon_linux.go:154), so no tenant prune runs beside it: through readPool, so R1's midpoint rule applies; reads its own staged entry, releases it with PersistentNetwork.Close (pool lock), then reads its own entry again and accepts only released",
	"internal/hostruntime/network_pool_restore_linux.go:inspectHeldPersistentNetwork":                                       "R18 held-network forwarding exemption (M5 r4 abandon w3pp-e4 plan and 00): through readPool after R17, so R1's midpoint rule applies; reads exactly the one live active claim's record (owner, slot, ifindex, digests) for the read-only owned-inventory proof; unlocked and read-only by design",
	"internal/hostruntime/persistent_recovery_linux.go:interruptedStartAbsent":                                              "LNX-01 interrupted-create absence proof: its own id only, under the pool lock; recoverInterruptedStart runs it only while persistent/X.stopped.json is absent (no D3 evidence)",
	"internal/hostruntime/persistent_recovery_unpinned_linux.go:unpinnedKernel.observe":                                     "N3 (LNX-18): its own id only, under the pool lock; like interruptedStartAbsent it runs only while persistent/X.stopped.json is absent (recoverInterruptedStart), refuses a staged claim and any tombstone of X, and releases only a claim written by the attributed dead helper (option (a)) or by no live process (option (b))",
	"internal/hostruntime/persistent_recovery_linux.go:recoveryNetworkClaim":                                                "R11 recovery: pool record or the owner's tombstone (pool lock)",
	"internal/hostruntime/persistent_unspawned_linux.go:unspawnedResourcesAbsent":                                           "R8 absent or released (pool lock): an unspawned transition launch without a prepared record (CKP-108), as transitionNeverNetworkAbsent",
	"internal/hostruntime/persistent_ownership_linux.go:persistentSession.ownershipNetworkClaim":                            "R6 its own live active record",
	"internal/hostruntime/checkpoint_network_linux.go:persistentSession.stagedOwnershipNetworkClaim":                        "R5 its own live staged record (pool lock)",
	"internal/hostruntime/checkpoint_resume_retirement_linux.go:retirementNetworkAbsent":                                    "R9 absent or released (pool lock)",
	"internal/hostruntime/checkpoint_transition_never_linux.go:transitionNeverNetworkAbsent":                                "R8 absent or released (pool lock)",
	"internal/hostruntime/qualification_lane_linux.go:qualificationFenceResidue":                                            "R18 qualification IDs only",
	"internal/hostruntime/qualification_lane_linux.go:qualificationIdleResidue":                                             "R18 qualification IDs only (through readPool)",
	"internal/hostruntime/qualification_history_retention_linux.go:openQualificationHistoryPool":                            "R22 history prune pool directory (SEC-90 slice 5a): opened and checked below the pinned network workspace as openPoolJournal does, plus exact mode 0700",
	"internal/hostruntime/qualification_history_retention_linux.go:pruneQualificationHistory":                               "R22 history prune: tenant midpoints read as released (readPoolRecordBytesAt below the pool descriptor it removes from)",
	"internal/hostruntime/tenant_network_retention_linux.go:PersistentFleet.pruneTenantNetworkHistoryLocked":                "the tenant prune itself (pool lock): reads and edits the pool below one descriptor opened beneath the pinned network workspace (openQualificationHistoryPool, readPoolRecordBytesAt; SEC-90 slice 5d)",
	"internal/hostruntime/tenant_network_retention_linux.go:tenantNetworkPoolPresent":                                       "the tenant prune's existence check of the pool directory before any lock; reads no record (SEC-90 slice 5d)",
	"internal/hostruntime/reboot_retirement.go:RecoveryGraph.wellFormed":                                                    "R14 graph: network directory identity",
	"internal/hostruntime/reboot_retirement.go:RecoveryGraph.qualificationHistoryValid":                                     "R18 compares captured active and released pool digests and qualification pruning order without reading live files",
	"internal/hostruntime/reboot_retirement.go:qualificationPoolRecordPath":                                                 "R18 qualification graph classifier",
	"internal/hostruntime/reboot_retirement.go:networkRecordOperation":                                                      "R14 graph classifier matches captured pool paths and released tombstones to route IDs without opening records",
	"internal/hostruntime/reboot_inventory_linux.go:inventoryPathRefusal":                                                   "R13 inventory capture: the walk's name-only root-family verdict (admits persistent-network, refuses a nested namespace); reads no record, inspectRetainedNetwork validates the content",
	"internal/hostruntime/reboot_inventory_linux.go:inspectRecoveryInventoryWithStamp":                                      "R13 inventory: network directory node",
	"internal/hostruntime/reboot_inventory_network_linux.go:recoveryInventorySnapshot.inspectRetainedNetworkJournal":        "R13 inventory: pool records and tombstones, with the owner's checkpoint-network journal (CKP-06 N2); inspectRetainedNetwork is its journal-less wrapper",
	"internal/hostruntime/reboot_inventory_qualification_pool_linux.go:recoveryInventorySnapshot.validateQualificationPool": "R18 qualification pool records only",
	"internal/hostruntime/reboot_inventory_restore_network_linux.go:restorePoolPath":                                        "R13 inventory: restore pool record names of the captured snapshot (CKP-06 N1); reads nothing",
	"internal/hostruntime/reboot_inventory_retired_routes_linux.go:recoveryInventorySnapshot.networkRecordsNamed":           "R13 inventory: a retired restricted route has no pool record (K8, fleet-route-retention.md §5)",
	"internal/serviceinstall/forwarding_runtime_linux.go:drainedWorkspaceWalk":                                              "R17 drain walk: skips the pool, ignores tombstones",
	"internal/nodeteardown/workspace_linux.go:planner.classifyWorkspace":                                                    "R17/R13 node teardown: name-only root-child admission of an owner-less root after the R17 drain verifier passed; reads no record, an owned root goes through the R13 inventory reader",
	"internal/createkill/names.go:NewNames":                                                                                 "R19 lab observer (LW4 create-kill payload, lab-only): names one live create operation's own claim records; Observe reads them read-only while the helper's supervisor cgroup is frozen, and absent is an accepted state",
}

// tenantRecoveryCallers lists every non-test call of inspectRecoveryResources*
// (design R12) with the gate that refuses an operation with D3 evidence (a
// valid persistent/X.stopped.json), so no recovery command can name a pruned
// allocation. "kind-pinned" callers recover checkpoint or transition resume
// operations, whose stop path (stopCheckpointLocked) never writes
// persistent/X.stopped.json, and whose owners D4's checkpoint lifecycle fence
// keeps out of the victim set. A caller that cannot be pinned keeps its
// operations out of the victim set instead.
var tenantRecoveryCallers = map[string]string{
	"internal/hostruntime/persistent_recovery_linux.go:inspectRecoveryResources":                                "wrapper of inspectRecoveryResourcesLocation; its callers are validatePersistentRecoveryResources and recoverPersistentResources (below) and the ordinary-resume callers",
	"internal/hostruntime/persistent_recovery_linux.go:inspectRecoveryResourcesMode":                            "wrapper of inspectRecoveryResourcesLocation (cold contained backend)",
	"internal/hostruntime/persistent_recovery_linux.go:validatePersistentRecoveryResources":                     "wrapper: recoverStopped refuses a stopped X before its intent; cold launch (coldLaunchOwnershipBound allows only X.intent.json and X.started.json); checkpoint exit recovery and transition terminal are kind-pinned",
	"internal/hostruntime/persistent_recovery_linux.go:recoverPersistentResources":                              "wrapper: recoverStopped cleans up at receipt time only without a stopped record; with an intent and no receipt it is NOT pinned, so tenantNetworkOpenRecoveries keeps X out of the victim set; cold launch and checkpoint exit as above",
	"internal/hostruntime/persistent_recovery_linux.go:validateInterruptedStartResources":                       "wrapper: recoverInterruptedStart validates only while persistent/X.stopped.json is absent, before its recovery intent",
	"internal/hostruntime/persistent_recovery_linux.go:recoverInterruptedStartResources":                        "wrapper: recoverInterruptedStart drains only while persistent/X.stopped.json is absent; with an intent and no receipt tenantNetworkOpenRecoveries keeps X out of the victim set",
	"internal/hostruntime/checkpoint_recovery_probe_linux.go:checkpointProbeResources":                          "kind-pinned: probe of a running checkpoint or transition resume (fleet entry, resumed, no stop)",
	"internal/hostruntime/checkpoint_cold_contained_backend_linux.go:validateContainedResources":                "explicit: coldContainedOwnershipBound allows only X.intent.json in persistent",
	"internal/hostruntime/checkpoint_cold_contained_backend_linux.go:terminateContainedResources":               "explicit: coldContainedOwnershipBound allows only X.intent.json in persistent",
	"internal/hostruntime/ordinary_resume_recovery_linux.go:PersistentFleet.prepareOrdinaryResumeRecoveryBound": "explicit: metadata refuses any persistent/X.* record",
	"internal/hostruntime/ordinary_resume_recovery_linux.go:PersistentFleet.executeOrdinaryResumeRecoveryBound": "explicit: metadata refuses any persistent/X.* record",
	"internal/hostruntime/ordinary_resume_recovery_linux.go:PersistentFleet.lookupOrdinaryResumeRecoveryBound":  "explicit: metadata refuses any persistent/X.* record",
	"internal/hostruntime/checkpoint_transition_ambiguous_linux.go:observeTransitionAmbiguousLocation":          "kind-pinned: transition resume with an execution record and no launch",
	"internal/hostruntime/checkpoint_transition_ambiguous_drain_linux.go:transitionAmbiguousDisposeResources":   "kind-pinned: transition ambiguous quarantined or retired owner phase",
	"internal/hostruntime/persistent_unspawned_linux.go:inspectUnspawned":                                       "kind-pinned: a transition resume launch with its unspawned record (CKP-108), which only the guarded transition boot writes; never_launched preparation and the repair authority",
	"internal/hostruntime/persistent_unspawned_linux.go:settleUnspawned":                                        "kind-pinned: as inspectUnspawned; the boot's own refusal and the never_launched execution drain it",
}

type tenantScanSite struct{ key, pos string }

// tenantScan returns every function (file:func, module-relative) whose body
// satisfies match.
func tenantScan(t *testing.T, match func(n ast.Node, text func(ast.Node) string) bool) map[string]string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	err = filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, raw, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		text := func(n ast.Node) string {
			return string(raw[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if n != nil && match(n, text) {
					found[filepath.ToSlash(rel)+":"+funcName(fn)] = fset.Position(n.Pos()).String()
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func tenantCompareSites(t *testing.T, what string, found map[string]string, listed map[string]string) {
	t.Helper()
	var problems []string
	for key, pos := range found {
		if _, ok := listed[key]; !ok {
			problems = append(problems, pos+": "+key+" is an unclassified "+what)
		}
	}
	for key := range listed {
		if _, ok := found[key]; !ok {
			problems = append(problems, key+" is listed as a "+what+" but no longer is one (stale entry)")
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}

func TestTenantNetworkPoolReadersAreClassified(t *testing.T) {
	found := tenantScan(t, func(n ast.Node, text func(ast.Node) string) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok {
				switch id.Name {
				case "readPool", "readPoolRecords", "readPoolRecordBytes", "readPoolRecordBytesAt":
					return true
				}
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				v := strings.ReplaceAll(text(x), "persistent-network-released", "")
				return strings.Contains(v, "persistent-network")
			}
		}
		return false
	})
	tenantCompareSites(t, "network pool reader", found, tenantPoolReaders)
}

func TestTenantNetworkRecoveryCallersArePinned(t *testing.T) {
	found := tenantScan(t, func(n ast.Node, _ func(ast.Node) string) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := call.Fun.(*ast.Ident)
		return ok && strings.HasPrefix(id.Name, "inspectRecoveryResources")
	})
	tenantCompareSites(t, "recovery resource inspection", found, tenantRecoveryCallers)
}
