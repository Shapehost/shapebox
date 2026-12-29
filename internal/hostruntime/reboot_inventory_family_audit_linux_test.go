//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// rebootInventoryOwnerFamilyAudit is the CKP-06 family audit
// (docs/reboot-inventory-reader.md, "Family audit"): every directory a helper
// writes under fleet/<owner>/, with the inventory's verdict. An empty value
// means accepted by an adapter; any other value is the exact refusal reason
// for that family directory.
var rebootInventoryOwnerFamilyAudit = map[string]string{
	"persistent":                  "",
	"persistent-ownership":        "",
	"persistent-lineage":          "",
	"persistent-checkpoints":      "",
	"persistent-disks":            "",
	persistentShutdownFamily:      "",
	tenantNetworkReleasedFamily:   "",
	persistentRecoveryFamily:      "",
	"checkpoint-artifacts":        "",
	"checkpoint-captures":         "",
	"checkpoint-collections":      "",
	"checkpoint-cleanup-files":    "",
	"guest-exec":                  "",
	"guest-exec-jobs":             "",
	execRetirementFamily:          "",
	guestFileFamily:               "",
	fleetRetiredRouteFamily:       "",
	resumeRetirementFamily:        "",
	resumeQuarantineFamily:        "",
	resumeDisposalFamily:          "",
	resumeRetirementRefusalFamily: "",
	ordinaryRecoveryFamily:        "",
	ordinaryDisposalFamily:        "",
	ordinaryQuarantineFamily:      "",
	ordinaryCleanupFamily:         "",
	// A completed machine delete (CKP-99, CKP-06 D1).
	persistentDeletionFamily: "",
	// The restricted warm resume's rebind journal (CKP-06 N2).
	"checkpoint-network":  "",
	"persistent-restarts": RecoveryRefusalRestartOwnershipHistory,
	// The per-owner import allocation journal (CKP-06 R1).
	importAllocationFamily: "",
	// A completed checkpoint delete (CKP-102, design CD1).
	checkpointCleanupFamily: "",
	// Typed by the CKP-102 abort-closure adapter (#675): the cold recovery
	// families wait for CKP-10 Q6.
	"checkpoint-cold-recovery":           RecoveryRefusalColdRecoveryHistory,
	damageAllocationJournal:              RecoveryRefusalColdRecoveryHistory,
	"checkpoint-cold-disposal":           RecoveryRefusalColdRecoveryHistory,
	"checkpoint-cold-launch-recovery":    RecoveryRefusalColdRecoveryHistory,
	"checkpoint-cold-contained-recovery": RecoveryRefusalColdRecoveryHistory,
	// A source startup witness alone must keep the owner on hold.
	damageWitnessName: RecoveryRefusalDamageFence,
	// Owner-root record files (CKP-06 A0): the snapshot restore and
	// publication import markers, accepted by slice R1.
	restoreMarkerName:         "",
	restorePreparedMarkerName: "",
	importMarkerName:          "",
	importPreparedMarkerName:  "",
	importDisksMarkerName:     "",
}

// rebootInventoryOwnerFamilyRefusal is the reason the walker gives an owner
// family directory it does not inventory, in its own order.
func rebootInventoryOwnerFamilyRefusal(family string) string {
	switch {
	case inventoryTransitionFamily(family):
		return RecoveryRefusalTransitionHistory
	case inventoryColdRecoveryFamily(family):
		return RecoveryRefusalColdRecoveryHistory
	case inventoryRefusedOwnerFamilies[family] != "":
		return inventoryRefusedOwnerFamilies[family]
	}
	return "unsupported_family"
}

// rebootInventoryRootContextAudit covers children of the registered root.
var rebootInventoryRootContextAudit = map[string]string{
	"fleet":                         "",
	"persistent-network":            "",
	"qualification":                 "",
	"runtime-base-profile.json":     "",
	"publication-import-allocation": RecoveryRefusalSnapshotPublicationHistory,
	// The owner-bound restore references (CKP-06 R1).
	snapshotRestoreDirectory: "",
	// The node-held artifact class (CKP-06 S1).
	"paired-snapshots":          "",
	"snapshot-exports":          "",
	"publication-import-aborts": "",
	// Accepted as unbound root context (CKP-06 P1).
	"qualification-provenance": "",
	// The legacy single-manager smoke journal (fence.go, journal.go).
	"operations": "unsupported_root_context",
	"runs":       "unsupported_root_context",
}

// rebootInventoryNonFamilyLiterals are matched by the source scan but are not
// directories under an owner or the root.
var rebootInventoryNonFamilyLiterals = map[string]string{
	"quarantine-source": "durableSyncDir label of a quarantine source parent",
	// A false match since #802: the scan resolves the identifier of
	// Mkdirat(statefd, key, 0700) in reboot_collection_linux.go (a
	// function-local key) through the unrelated route-kind assignment
	// key = "guest" in network_pool_restore_linux.go (inspectHeldPersistentNetwork). It names
	// no directory.
	"guest": "route-kind key of the held network's route check, matched through an unrelated local identifier",
}

// TestRebootInventoryFamilyAuditCoversWriters scans the runtime sources for
// every directory literal joined to a workspace, target or source directory
// and requires each to be classified by the audit, and checks the audit
// against the reader's own tables.
func TestRebootInventoryFamilyAuditCoversWriters(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	joined := regexp.MustCompile(`(?:Workspace|workspace|target|source), "([a-z][a-z0-9-]*)"`)
	// A record file written directly into a workspace (an owner's
	// fleet/<owner>/ or the registered root) is a family of its own: the
	// walk meets it at the same depth as a family directory (CKP-06 A0).
	// SEC-90 slice 5e: the publication import writes and reads its markers
	// below the pinned owner workspace descriptor ws.
	joinedFile := regexp.MustCompile(`(?:Workspace|workspace|\(ws), "([a-z][a-z0-9-]*\.json)"`)
	// SEC-90: a family made below a pinned workspace descriptor is made
	// with mkdirJournalAt (slice 5d: the tenant tombstone directory).
	made := regexp.MustCompile(`(?:checkpointDirectory\([a-zA-Z.]+|Mkdirat\([a-zA-Z.]+|mkdirJournalAt\([a-zA-Z.]+|create\(ws), "([a-z][a-z0-9-]*)"`)
	// A family named by a constant (fleetRetiredRouteFamily,
	// tenantNetworkReleasedFamily, ...) is joined by identifier, so the
	// identifier forms are resolved through the package's string constants.
	joinedName := regexp.MustCompile(`(?:Workspace|workspace|target|source), ([A-Za-z_][A-Za-z0-9_]*)[,)]`)
	madeName := regexp.MustCompile(`(?:writeDamagePin\(m\.lock|checkpointDirectory\([a-zA-Z.]+|Mkdirat\([a-zA-Z.]+|mkdirJournalAt\([a-zA-Z.]+|create\(ws), ([A-Za-z_][A-Za-z0-9_]*)[,)]`)
	constant := regexp.MustCompile(`(?m)^\s*(?:const\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([a-z][a-z0-9-]*(?:\.json)?)"\s*$`)
	alias := regexp.MustCompile(`(?m)^\s*(?:const\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*$`)
	found := map[string]bool{}
	constants := map[string]string{}
	aliases := map[string]string{}
	var names []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{joined, joinedFile, made} {
			for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
				found[m[1]] = true
			}
		}
		for _, m := range constant.FindAllStringSubmatch(string(raw), -1) {
			constants[m[1]] = m[2]
		}
		for _, m := range alias.FindAllStringSubmatch(string(raw), -1) {
			aliases[m[1]] = m[2]
		}
		for _, re := range []*regexp.Regexp{joinedName, madeName} {
			for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
				names = append(names, m[1])
			}
		}
	}

	for _, identifier := range names {
		for hops := 0; hops < 4 && constants[identifier] == ""; hops++ {
			identifier = aliases[identifier]
		}
		if literal := constants[identifier]; literal != "" {
			found[literal] = true

		}
	}
	for _, family := range []string{damageWitnessName, damageAllocationJournal, fleetRetiredRouteFamily, tenantNetworkReleasedFamily, resumeRetirementRefusalFamily, "restore-prepared.json", "publication-import-prepared.json"} {
		if !found[family] {
			t.Errorf("constant-named family %s not found by the source scan", family)
		}
	}
	for literal := range found {
		_, owner := rebootInventoryOwnerFamilyAudit[literal]
		_, root := rebootInventoryRootContextAudit[literal]
		_, other := rebootInventoryNonFamilyLiterals[literal]
		if !owner && !root && !other && !inventoryTransitionFamily(literal) {
			t.Errorf("runtime directory literal %q is not in the family audit", literal)
		}
	}
	for family, reason := range rebootInventoryOwnerFamilyAudit {
		supported := inventorySupportedFamily(family)
		switch {
		case reason == "" && !supported:
			t.Errorf("%s audited as accepted but not inventoried", family)
		case reason != "" && supported:
			t.Errorf("%s audited as refused but inventoried", family)
		case reason != "" && rebootInventoryOwnerFamilyRefusal(family) != reason:
			t.Errorf("%s: reader refuses %q, audit %q", family, rebootInventoryOwnerFamilyRefusal(family), reason)
		}
	}
	for family := range inventoryRefusedOwnerFamilies {
		if _, ok := rebootInventoryOwnerFamilyAudit[family]; !ok {
			t.Errorf("refused family %s missing from the audit", family)
		}
	}
	for child, reason := range inventoryRefusedRootContexts {
		if rebootInventoryRootContextAudit[child] != reason {
			t.Errorf("root context %s: table %q, audit %q", child, reason, rebootInventoryRootContextAudit[child])
		}
	}
}

// TestRebootInventoryRefusesUnadaptedFamiliesByName places each refused
// family and root context as an empty directory or JSON file in a valid root
// and requires its typed refusal at exactly that path.
func TestRebootInventoryRefusesUnadaptedFamiliesByName(t *testing.T) {
	type place struct{ name, relative, reason string }
	var places []place
	for family, reason := range rebootInventoryOwnerFamilyAudit {
		if reason != "" {
			places = append(places, place{"owner/" + family, "fleet/%/" + family, reason})
		}
	}
	for _, family := range []string{"checkpoint-transition-retirements", "checkpoint-transition-quarantine"} {
		places = append(places, place{"owner/" + family, "fleet/%/" + family, RecoveryRefusalTransitionHistory})
	}
	for child, reason := range rebootInventoryRootContextAudit {
		if reason != "" {
			places = append(places, place{"root/" + child, child, reason})
		}
	}
	sort.Slice(places, func(i, j int) bool { return places[i].name < places[j].name })
	for _, p := range places {
		t.Run(p.name, func(t *testing.T) {
			q, add := inventoryFixture(t)
			owner := strings.Repeat("a", 32)
			add(owner, owner, 65536)
			q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
			if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
				t.Fatal("baseline refused", e)
			}
			relative := strings.ReplaceAll(p.relative, "%", owner)
			if strings.HasSuffix(relative, ".json") {
				// A record-file family: a well-formed root-owned record,
				// refused by name before it is read.
				if e := os.WriteFile(filepath.Join(q.FleetProfile.Workspace, relative), []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			} else if e := os.Mkdir(filepath.Join(q.FleetProfile.Workspace, relative), 0700); e != nil {
				t.Fatal(e)
			}
			_, e := InspectRecoveryInventory(context.Background(), q)
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("not refused: %v", e)
			}
			if refusal.Path != relative {
				t.Fatalf("refusal at %q, want %q", refusal.Path, relative)
			}
			if refusal.Reason != p.reason {
				t.Fatalf("refusal %q, want %q", refusal.Reason, p.reason)
			}
		})
	}
}
