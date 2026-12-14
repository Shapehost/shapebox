package hostruntime

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

func rebootCollectionContract(t *testing.T) (RecoveryGraph, RebootRetirementCommand, RebootRetirementResult, RebootCollectionCommand, RebootCollectionResult) {
	t.Helper()
	g, retirement, retired := rebootFixture()
	fresh := retirement.Registration
	fresh.RegistrationID = strings.Repeat("3", 32)
	c := RebootCollectionCommand{Version: 1, OperationID: strings.Repeat("4", 32), ProjectID: retirement.ProjectID, MachineID: retirement.MachineID, RetirementOperationID: retirement.OperationID, RetirementCommandSHA256: RebootRetirementCommandSHA256(retirement), RetirementResultSHA256: RebootRetirementResultSHA256(retired), SelectedOwnerIDs: retirement.SelectedOwnerIDs, SelectedOperationIDs: retirement.SelectedOperationIDs, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, retirement.ProjectID, retirement.MachineID), Registration: fresh, RegistrationSHA256: fresh.SHA256(), Reservations: RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{{CheckpointID: strings.Repeat("5", 32), DiskMiB: 100}}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: fresh.IssuedAt.Add(time.Second), StorageLossAcknowledged: true}
	owner := g.Owners[0]
	resources := []RebootCollectionResource{
		{Path: "fleet/" + owner.OwnerOperationID, Type: "directory", Identity: owner.Directory.Identity, UID: owner.Directory.UID, GID: owner.Directory.GID, Mode: owner.Directory.Mode},
	}
	for _, n := range g.Nodes {
		resources = append(resources, RebootCollectionResource{Path: n.Path, Type: "file", Identity: n.Identity, UID: n.UID, GID: n.GID, Mode: n.Mode, Links: 1, Size: n.Size, ContentSHA256: n.ContentSHA256, ModifiedUnixNano: 7})
	}
	resources = append(resources, RebootCollectionResource{Path: "fleet/" + owner.OwnerOperationID + "/ownership", Type: "directory", Identity: ObjectIdentity{1, 50}, UID: owner.RuntimeUID, GID: owner.RuntimeGID, Mode: 0700})
	sortCollectionResources(resources)
	quarantine := ObjectIdentity{1, 99}
	intent := rebootHash("collection-intent", rebootCollectionIntentFor(c, g, resources))
	current := retired.CurrentGeneration
	r := RebootCollectionResult{Version: 1, CommandSHA256: c.SHA256For(g), GraphSHA256: g.SHA256(), IntentSHA256: intent, QuarantineIdentity: quarantine, QuarantinedSHA256: rebootHash("collection-quarantined", rebootCollectionQuarantined{1, intent, quarantine}), Resources: resources, RemovedBytes: collectionRemovedBytes(resources), OldBootID: c.Registration.OldGeneration.BootID, CurrentGeneration: current, TerminationBasis: RebootCollectionBasis, RuntimeAbsent: true, CompletedAt: c.IssuedAt.Add(time.Second)}
	return g, retirement, retired, c, r
}

func sortCollectionResources(r []RebootCollectionResource) {
	for i := range r {
		for j := i + 1; j < len(r); j++ {
			if r[j].Path < r[i].Path {
				r[i], r[j] = r[j], r[i]
			}
		}
	}
}

func TestRebootCollectionCommandBindsRetirementAndScope(t *testing.T) {
	g, retirement, retired, c, r := rebootCollectionContract(t)
	if !c.ValidFor(g) || !c.MatchesRetirement(retirement, retired) || !r.ValidFor(c, g) {
		t.Fatal("invalid fixture")
	}
	raw, _ := json.Marshal(c)
	var decoded RebootCollectionCommand
	if json.Unmarshal(raw, &decoded) != nil || decoded.SHA256For(g) != c.SHA256For(g) {
		t.Fatal("unstable command hash")
	}
	cases := map[string]func(*RebootCollectionCommand){
		"no storage acknowledgment": func(c *RebootCollectionCommand) { c.StorageLossAcknowledged = false },
		"foreign machine":           func(c *RebootCollectionCommand) { c.MachineID = strings.Repeat("9", 32) },
		"omitted owner":             func(c *RebootCollectionCommand) { c.SelectedOwnerIDs = []string{} },
		"extra route": func(c *RebootCollectionCommand) {
			c.SelectedOperationIDs = append(c.SelectedOperationIDs, strings.Repeat("9", 32))
		},
		"subgraph":           func(c *RebootCollectionCommand) { c.OwnerSubgraphSHA256 = strings.Repeat("0", 64) },
		"retirement hash":    func(c *RebootCollectionCommand) { c.RetirementCommandSHA256 = "x" },
		"same as retirement": func(c *RebootCollectionCommand) { c.OperationID = c.RetirementOperationID },
		"zero machine disk":  func(c *RebootCollectionCommand) { c.Reservations.MachineDiskMiB = 0 },
		"nil checkpoints":    func(c *RebootCollectionCommand) { c.Reservations.Checkpoints = nil },
		"duplicate checkpoint": func(c *RebootCollectionCommand) {
			c.Reservations.Checkpoints = append(c.Reservations.Checkpoints, c.Reservations.Checkpoints[0])
		},
		"registration hash":   func(c *RebootCollectionCommand) { c.RegistrationSHA256 = strings.Repeat("0", 64) },
		"issued after expiry": func(c *RebootCollectionCommand) { c.IssuedAt = c.Registration.ExpiresAt },
		"operation is owner":  func(c *RebootCollectionCommand) { c.OperationID = c.SelectedOwnerIDs[0] },
	}
	for name, mutate := range cases {
		changed := c
		changed.SelectedOwnerIDs = append([]string(nil), c.SelectedOwnerIDs...)
		changed.SelectedOperationIDs = append([]string(nil), c.SelectedOperationIDs...)
		changed.Reservations.Checkpoints = append([]RebootCollectionCheckpointHold(nil), c.Reservations.Checkpoints...)
		mutate(&changed)
		if changed.ValidFor(g) {
			t.Fatal("accepted", name)
		}
	}
	other := retirement
	other.MachineID = strings.Repeat("9", 32)
	if c.MatchesRetirement(other, retired) {
		t.Fatal("foreign retirement accepted")
	}
	otherResult := retired
	otherResult.CompletedAt = otherResult.CompletedAt.Add(time.Second)
	if c.MatchesRetirement(retirement, otherResult) {
		t.Fatal("different retirement receipt accepted")
	}
}

func TestRebootCollectionRefusesSurvivingReferences(t *testing.T) {
	g, _, _, c, _ := rebootCollectionContract(t)
	owner := g.Owners[0]
	// A reference from the owner's storage to any unselected record (here the
	// shared base profile) is a surviving dependency: collection refuses.
	base := RecoveryGraphNode{Kind: "base", Path: "runtime-base-profile.json", Identity: ObjectIdentity{1, 70}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: strings.Repeat("c", 64)}
	g.Nodes = append([]RecoveryGraphNode{base}, g.Nodes...)
	g.Edges = []RecoveryGraphEdge{{Kind: "backing", From: g.Nodes[2].Path, To: base.Path}}
	if !g.Valid() {
		t.Fatal("fixture graph invalid")
	}
	if RebootCollectionOwnerSubgraphSHA256(g, owner.ProjectID, owner.MachineID) != "" {
		t.Fatal("cross-selection reference collected")
	}
	// Shared persistent-network records are outside owner storage: refused.
	g, _, _, _, _ = rebootCollectionContract(t)
	network := RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: ObjectIdentity{1, 80}, Mode: 0700}
	g.NetworkDirectory = &network
	restrictedGraphOwner(t, &g, owner.OwnerOperationID)
	g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: "network", OwnerOperationID: owner.OwnerOperationID, Path: "persistent-network/" + owner.OwnerOperationID + ".intent.json", Identity: ObjectIdentity{1, 81}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: strings.Repeat("c", 64)})
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	if !g.Valid() {
		t.Fatal("network fixture graph invalid")
	}
	if RebootCollectionOwnerSubgraphSHA256(g, owner.ProjectID, owner.MachineID) != "" {
		t.Fatal("shared network record collected")
	}
	if c.ValidFor(g) {
		t.Fatal("command valid for a graph with shared records")
	}
}

func TestRebootCollectionResultRequiresExactInventory(t *testing.T) {
	g, _, _, c, r := rebootCollectionContract(t)
	cases := map[string]func(*RebootCollectionResult){
		"missing registered file": func(r *RebootCollectionResult) { r.Resources = r.Resources[:len(r.Resources)-1] },
		"foreign file": func(r *RebootCollectionResult) {
			r.Resources = append(r.Resources, RebootCollectionResource{Path: "fleet/" + g.Owners[0].OwnerOperationID + "/zz", Type: "file", Identity: ObjectIdentity{1, 200}, Mode: 0600, Links: 1, Size: 1, ContentSHA256: strings.Repeat("1", 64)})
		},
		"changed hash":     func(r *RebootCollectionResult) { r.Resources[1].ContentSHA256 = strings.Repeat("0", 64) },
		"hard link":        func(r *RebootCollectionResult) { r.Resources[1].Links = 2 },
		"foreign dir uid":  func(r *RebootCollectionResult) { r.Resources[2].UID = 4242 },
		"owner identity":   func(r *RebootCollectionResult) { r.Resources[0].Identity.Inode = 300 },
		"removed bytes":    func(r *RebootCollectionResult) { r.RemovedBytes++ },
		"quarantine alias": func(r *RebootCollectionResult) { r.QuarantineIdentity = r.Resources[0].Identity },
		"intent":           func(r *RebootCollectionResult) { r.IntentSHA256 = strings.Repeat("0", 64) },
		"old boot current": func(r *RebootCollectionResult) { r.CurrentGeneration = c.Registration.OldGeneration },
		"runtime unproven": func(r *RebootCollectionResult) { r.RuntimeAbsent = false },
		"basis":            func(r *RebootCollectionResult) { r.TerminationBasis = "graceful_shutdown" },
		"unsorted": func(r *RebootCollectionResult) {
			r.Resources[0], r.Resources[1] = r.Resources[1], r.Resources[0]
		},
	}
	for name, mutate := range cases {
		changed := r
		changed.Resources = append([]RebootCollectionResource(nil), r.Resources...)
		mutate(&changed)
		if changed.ValidFor(c, g) {
			t.Fatal("accepted", name)
		}
	}
}

func TestRebootCollectionRepairAuthority(t *testing.T) {
	g, _, _, c, _ := rebootCollectionContract(t)
	authority := RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g)}
	in := RebootCollectionExecution{Command: c, Graph: g, Authority: authority}
	if !in.Valid() {
		t.Fatal("original authority refused")
	}
	repair := RebootCollectionRepair{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g), Generation: 2, IssuedAt: c.IssuedAt.Add(time.Hour), ExpiresAt: c.IssuedAt.Add(time.Hour + 10*time.Minute)}
	in.Repair = &repair
	in.Authority = RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g), Generation: 2, RepairSHA256: repair.SHA256()}
	if !in.Valid() {
		t.Fatal("repair authority refused")
	}
	for name, mutate := range map[string]func(*RebootCollectionExecution){
		"generation mismatch": func(e *RebootCollectionExecution) { e.Authority.Generation = 1 },
		"repair hash":         func(e *RebootCollectionExecution) { e.Authority.RepairSHA256 = strings.Repeat("0", 64) },
		"unbounded":           func(e *RebootCollectionExecution) { r := *e.Repair; r.Generation = 17; e.Repair = &r },
		"long window": func(e *RebootCollectionExecution) {
			r := *e.Repair
			r.ExpiresAt = r.IssuedAt.Add(time.Hour)
			e.Repair = &r
		},
		"other command": func(e *RebootCollectionExecution) {
			r := *e.Repair
			r.CommandSHA256 = strings.Repeat("0", 64)
			e.Repair = &r
		},
		"original with repair": func(e *RebootCollectionExecution) { e.Authority.Generation = 0; e.Authority.RepairSHA256 = "" },
	} {
		changed := in
		mutate(&changed)
		if changed.Valid() {
			t.Fatal("accepted", name)
		}
	}
}

func TestRebootCollectionJournalNames(t *testing.T) {
	op := strings.Repeat("a", 32)
	for _, name := range []string{op + ".collect-intent.json", op + ".collect-quarantined.json", op + ".collect-result.json"} {
		if !rebootCollectionJournalName(name) {
			t.Fatal("refused", name)
		}
	}
	for _, name := range []string{op + ".intent.json", op + ".result.json", "x.collect-intent.json", op + ".collect-intent.json.tmp", "root.json"} {
		if rebootCollectionJournalName(name) {
			t.Fatal("accepted", name)
		}
	}
}

// TestRebootCleanedCollectionCommandBindsCleanup pins the version 2 (cleaned
// owner) command: it binds the accepted cleanup's receipt by digest to the
// registered owner record instead of a retirement, selects only that owner,
// binds no hold, and can never be read as a retirement-backed collection.
func TestRebootCleanedCollectionCommandBindsCleanup(t *testing.T) {
	g, retirement, retired, v1, _ := rebootCollectionContract(t)
	owner := g.Owners[0].OwnerOperationID
	cleanup := strings.Repeat("1f", 16)
	record := strings.Repeat("ab", 32)
	g.Nodes = append(append([]RecoveryGraphNode(nil), g.Nodes...), RecoveryGraphNode{Kind: "result", OwnerOperationID: owner, Path: RebootCleanedOwnerRecordPath(owner, cleanup), Identity: ObjectIdentity{1, 777}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: record})
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	if !g.Valid() {
		t.Fatal("cleaned graph fixture invalid")
	}
	fresh := v1.Registration
	fresh.GraphSHA256 = g.SHA256()
	binding := RebootCleanedOwnerBinding{OwnerOperationID: owner, CleanupOperationID: cleanup, ResultSHA256: strings.Repeat("cd", 32), RecordSHA256: record}
	c := RebootCollectionCommand{Version: 2, OperationID: v1.OperationID, ProjectID: v1.ProjectID, MachineID: v1.MachineID, SelectedOwnerIDs: v1.SelectedOwnerIDs, SelectedOperationIDs: v1.SelectedOperationIDs, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, v1.ProjectID, v1.MachineID), Registration: fresh, RegistrationSHA256: fresh.SHA256(), Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: v1.IssuedAt, StorageLossAcknowledged: true, CleanedOwner: &binding}
	if !c.ValidFor(g) || c.SHA256For(g) == "" {
		t.Fatal("cleaned collection command refused")
	}
	if c.MatchesRetirement(retirement, retired) {
		t.Fatal("cleaned collection matched a retirement")
	}
	cases := map[string]func(*RebootCollectionCommand){
		"version 1 with cleanup": func(c *RebootCollectionCommand) { c.Version = 1 },
		"version 3":              func(c *RebootCollectionCommand) { c.Version = 3 },
		"no binding":             func(c *RebootCollectionCommand) { c.CleanedOwner = nil },
		"record digest":          func(c *RebootCollectionCommand) { c.CleanedOwner.RecordSHA256 = strings.Repeat("0", 64) },
		"result digest":          func(c *RebootCollectionCommand) { c.CleanedOwner.ResultSHA256 = "x" },
		"other cleanup":          func(c *RebootCollectionCommand) { c.CleanedOwner.CleanupOperationID = strings.Repeat("2e", 16) },
		"other owner":            func(c *RebootCollectionCommand) { c.CleanedOwner.OwnerOperationID = strings.Repeat("9", 32) },
		"operation is cleanup":   func(c *RebootCollectionCommand) { c.OperationID = cleanup },
		"retirement bound":       func(c *RebootCollectionCommand) { c.RetirementOperationID = retirement.OperationID },
		"retirement hash":        func(c *RebootCollectionCommand) { c.RetirementResultSHA256 = strings.Repeat("0", 64) },
		"machine disk hold":      func(c *RebootCollectionCommand) { c.Reservations.MachineDiskMiB = 8192 },
		"checkpoint hold": func(c *RebootCollectionCommand) {
			c.Reservations.Checkpoints = []RebootCollectionCheckpointHold{{CheckpointID: strings.Repeat("5", 32), DiskMiB: 1}}
		},
		"nil copies":              func(c *RebootCollectionCommand) { c.Reservations.ResumeCopies = nil },
		"subgraph":                func(c *RebootCollectionCommand) { c.OwnerSubgraphSHA256 = strings.Repeat("0", 64) },
		"no storage acknowledged": func(c *RebootCollectionCommand) { c.StorageLossAcknowledged = false },
	}
	for name, mutate := range cases {
		changed := c
		b := *c.CleanedOwner
		changed.CleanedOwner = &b
		mutate(&changed)
		if changed.ValidFor(g) {
			t.Error("accepted", name)
		}
	}
	// The bound record must be the owner's registered result record.
	for name, change := range map[string]func(*RecoveryGraphNode){
		"kind":  func(n *RecoveryGraphNode) { n.Kind = "intent" },
		"owner": func(n *RecoveryGraphNode) { n.ContentSHA256 = strings.Repeat("0", 64) },
	} {
		other := g
		other.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
		for i := range other.Nodes {
			if other.Nodes[i].Path == RebootCleanedOwnerRecordPath(owner, cleanup) {
				change(&other.Nodes[i])
			}
		}
		sort.Slice(other.Nodes, func(i, j int) bool { return other.Nodes[i].key() < other.Nodes[j].key() })
		if RebootCleanedOwnerBound(other, binding) {
			t.Error("bound record substituted", name)
		}
	}
	// Version 1 never carries a cleanup binding.
	v1.Registration, v1.RegistrationSHA256, v1.OwnerSubgraphSHA256 = fresh, fresh.SHA256(), c.OwnerSubgraphSHA256
	if !v1.ValidFor(g) {
		t.Fatal("retirement-backed collection fixture refused on the cleaned graph")
	}
	v1.CleanedOwner = &binding
	if v1.ValidFor(g) {
		t.Fatal("retirement-backed collection accepted a cleanup binding")
	}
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
