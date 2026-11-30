package hostruntime

import (
	"sort"
	"strings"
	"testing"
)

// rebootDeletedCollectionFixture is the collection contract's graph with the
// selected owner's completed delete pair keyed by the owner's own route.
func rebootDeletedCollectionFixture(t *testing.T) (RecoveryGraph, RebootRetirementCommand, RebootRetirementResult, RebootCollectionCommand, RebootDeletedOwnerBinding) {
	t.Helper()
	g, retirement, retired, v1, _ := rebootCollectionContract(t)
	owner := g.Owners[0].OwnerOperationID
	var command string
	for _, n := range g.Nodes {
		if n.Route != nil && n.Route.OperationID == owner {
			command = n.Route.CommandSHA256
		}
	}
	digest := strings.Repeat("ab", 32)
	g.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
	for i, phase := range []string{"intent", "receipt"} {
		kind := map[string]string{"intent": "intent", "receipt": "result"}[phase]
		g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: kind, OwnerOperationID: owner, Path: RebootDeletedOwnerRecordPath(owner, owner, phase), Identity: ObjectIdentity{1, uint64(777 + i)}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: digest})
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	if !g.Valid() {
		t.Fatal("deleted graph fixture invalid")
	}
	fresh := v1.Registration
	fresh.GraphSHA256 = g.SHA256()
	binding := RebootDeletedOwnerBinding{OwnerOperationID: owner, HeadOperationID: owner, DeleteOperationID: strings.Repeat("1d", 16), CommandSHA256: command, ReceiptSHA256: digest}
	c := RebootCollectionCommand{Version: 2, OperationID: v1.OperationID, ProjectID: v1.ProjectID, MachineID: v1.MachineID, SelectedOwnerIDs: v1.SelectedOwnerIDs, SelectedOperationIDs: v1.SelectedOperationIDs, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, v1.ProjectID, v1.MachineID), Registration: fresh, RegistrationSHA256: fresh.SHA256(), Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: v1.IssuedAt, StorageLossAcknowledged: true, DeletedOwner: &binding}
	v1.Registration, v1.RegistrationSHA256, v1.OwnerSubgraphSHA256 = fresh, fresh.SHA256(), c.OwnerSubgraphSHA256
	return g, retirement, retired, c, binding
}

// TestRebootDeletedCollectionCommandBindsDeletion pins the version 2
// DeletedOwner variant: it binds the completed deletion's raw receipt digest
// to the registered intent and receipt, selects only that owner, binds no
// hold, carries exactly one variant, and never appears in a version 1 or 3
// command.
func TestRebootDeletedCollectionCommandBindsDeletion(t *testing.T) {
	g, retirement, retired, c, binding := rebootDeletedCollectionFixture(t)
	if !c.ValidFor(g) || c.SHA256For(g) == "" {
		t.Fatal("deleted collection command refused")
	}
	if c.MatchesRetirement(retirement, retired) {
		t.Fatal("deleted collection matched a retirement")
	}
	cleaned := RebootCleanedOwnerBinding{OwnerOperationID: binding.OwnerOperationID, CleanupOperationID: strings.Repeat("1f", 16), ResultSHA256: strings.Repeat("cd", 32), RecordSHA256: strings.Repeat("ab", 32)}
	cases := map[string]func(*RebootCollectionCommand){
		"version 1":               func(c *RebootCollectionCommand) { c.Version = 1 },
		"version 3":               func(c *RebootCollectionCommand) { c.Version = 3 },
		"no binding":              func(c *RebootCollectionCommand) { c.DeletedOwner = nil },
		"both variants":           func(c *RebootCollectionCommand) { c.CleanedOwner = &cleaned },
		"receipt digest":          func(c *RebootCollectionCommand) { c.DeletedOwner.ReceiptSHA256 = strings.Repeat("0", 64) },
		"receipt digest invalid":  func(c *RebootCollectionCommand) { c.DeletedOwner.ReceiptSHA256 = "x" },
		"command":                 func(c *RebootCollectionCommand) { c.DeletedOwner.CommandSHA256 = strings.Repeat("0", 64) },
		"other head":              func(c *RebootCollectionCommand) { c.DeletedOwner.HeadOperationID = strings.Repeat("2e", 16) },
		"other owner":             func(c *RebootCollectionCommand) { c.DeletedOwner.OwnerOperationID = strings.Repeat("9", 32) },
		"delete is owner":         func(c *RebootCollectionCommand) { c.DeletedOwner.DeleteOperationID = c.DeletedOwner.OwnerOperationID },
		"delete invalid":          func(c *RebootCollectionCommand) { c.DeletedOwner.DeleteOperationID = "x" },
		"operation is delete":     func(c *RebootCollectionCommand) { c.OperationID = c.DeletedOwner.DeleteOperationID },
		"operation is head":       func(c *RebootCollectionCommand) { c.OperationID = c.DeletedOwner.HeadOperationID },
		"retirement bound":        func(c *RebootCollectionCommand) { c.RetirementOperationID = retirement.OperationID },
		"retirement command hash": func(c *RebootCollectionCommand) { c.RetirementCommandSHA256 = strings.Repeat("0", 64) },
		"retirement hash":         func(c *RebootCollectionCommand) { c.RetirementResultSHA256 = strings.Repeat("0", 64) },
		"machine disk hold":       func(c *RebootCollectionCommand) { c.Reservations.MachineDiskMiB = 8192 },
		"checkpoint hold": func(c *RebootCollectionCommand) {
			c.Reservations.Checkpoints = []RebootCollectionCheckpointHold{{CheckpointID: strings.Repeat("5", 32), DiskMiB: 1}}
		},
		"nil copies": func(c *RebootCollectionCommand) { c.Reservations.ResumeCopies = nil },
		"second owner selected": func(c *RebootCollectionCommand) {
			c.SelectedOwnerIDs = append(c.SelectedOwnerIDs, strings.Repeat("9", 32))
		},
		"subgraph":                func(c *RebootCollectionCommand) { c.OwnerSubgraphSHA256 = strings.Repeat("0", 64) },
		"no storage acknowledged": func(c *RebootCollectionCommand) { c.StorageLossAcknowledged = false },
	}
	for name, mutate := range cases {
		changed := c
		b := *c.DeletedOwner
		changed.DeletedOwner = &b
		changed.SelectedOwnerIDs = append([]string(nil), c.SelectedOwnerIDs...)
		mutate(&changed)
		if changed.ValidFor(g) {
			t.Error("accepted", name)
		}
	}
	// The bound records must be the owner's registered intent and receipt,
	// the only deletion records, beside no cleanup record, with the head
	// route of the owner and the bound command.
	owner := binding.OwnerOperationID
	for name, change := range map[string]func(*RecoveryGraph){
		"receipt kind": func(g *RecoveryGraph) {
			setNode(g, RebootDeletedOwnerRecordPath(owner, owner, "receipt"), func(n *RecoveryGraphNode) { n.Kind = "intent" })
		},
		"intent kind": func(g *RecoveryGraph) {
			setNode(g, RebootDeletedOwnerRecordPath(owner, owner, "intent"), func(n *RecoveryGraphNode) { n.Kind = "result" })
		},
		"receipt digest": func(g *RecoveryGraph) {
			setNode(g, RebootDeletedOwnerRecordPath(owner, owner, "receipt"), func(n *RecoveryGraphNode) { n.ContentSHA256 = strings.Repeat("0", 64) })
		},
		"intent digest": func(g *RecoveryGraph) {
			setNode(g, RebootDeletedOwnerRecordPath(owner, owner, "intent"), func(n *RecoveryGraphNode) { n.ContentSHA256 = strings.Repeat("0", 64) })
		},
		"receipt owner": func(g *RecoveryGraph) {
			setNode(g, RebootDeletedOwnerRecordPath(owner, owner, "receipt"), func(n *RecoveryGraphNode) { n.OwnerOperationID = strings.Repeat("9", 32) })
		},
		"intent owner": func(g *RecoveryGraph) {
			setNode(g, RebootDeletedOwnerRecordPath(owner, owner, "intent"), func(n *RecoveryGraphNode) { n.OwnerOperationID = strings.Repeat("9", 32) })
		},
		"receipt missing": func(g *RecoveryGraph) { dropNode(g, RebootDeletedOwnerRecordPath(owner, owner, "receipt")) },
		"intent missing":  func(g *RecoveryGraph) { dropNode(g, RebootDeletedOwnerRecordPath(owner, owner, "intent")) },
		"second record": func(g *RecoveryGraph) {
			g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: "result", OwnerOperationID: owner, Path: RebootDeletedOwnerRecordPath(owner, strings.Repeat("2e", 16), "receipt"), Identity: ObjectIdentity{1, 790}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: binding.ReceiptSHA256})
		},
		"cleanup record": func(g *RecoveryGraph) {
			g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: "result", OwnerOperationID: owner, Path: RebootCleanedOwnerRecordPath(owner, strings.Repeat("1f", 16)), Identity: ObjectIdentity{1, 791}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: binding.ReceiptSHA256})
		},
		"head route command": func(g *RecoveryGraph) {
			for i := range g.Nodes {
				if g.Nodes[i].Route != nil && g.Nodes[i].Route.OperationID == owner {
					r := *g.Nodes[i].Route
					r.CommandSHA256 = strings.Repeat("0", 64)
					g.Nodes[i].Route = &r
				}
			}
		},
		"head route owner": func(g *RecoveryGraph) {
			for i := range g.Nodes {
				if g.Nodes[i].Route != nil && g.Nodes[i].Route.OperationID == owner {
					r := *g.Nodes[i].Route
					r.Owner = strings.Repeat("9", 32)
					g.Nodes[i].Route = &r
				}
			}
		},
		"head route missing": func(g *RecoveryGraph) {
			for i := range g.Nodes {
				if g.Nodes[i].Route != nil && g.Nodes[i].Route.OperationID == owner {
					g.Nodes = append(g.Nodes[:i], g.Nodes[i+1:]...)
					return
				}
			}
		},
	} {
		other := g
		other.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
		change(&other)
		if RebootDeletedOwnerBound(other, binding) {
			t.Error("bound records substituted", name)
		}
	}
	if !RebootDeletedOwnerBound(g, binding) {
		t.Fatal("baseline graph unbound")
	}
	// Versions 1 and 3 never carry a deletion binding.
	_, _, _, v1, _ := rebootCollectionContract(t)
	v1.Registration, v1.RegistrationSHA256, v1.OwnerSubgraphSHA256 = c.Registration, c.RegistrationSHA256, c.OwnerSubgraphSHA256
	if !v1.ValidFor(g) {
		t.Fatal("retirement-backed collection fixture refused on the deleted graph")
	}
	v1.DeletedOwner = &binding
	if v1.ValidFor(g) {
		t.Fatal("retirement-backed collection accepted a deletion binding")
	}
	// Both variants at once, even with each one bound by the graph.
	withCleanup := g
	withCleanup.Nodes = append(append([]RecoveryGraphNode(nil), g.Nodes...), RecoveryGraphNode{Kind: "result", OwnerOperationID: owner, Path: RebootCleanedOwnerRecordPath(owner, cleaned.CleanupOperationID), Identity: ObjectIdentity{1, 792}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: cleaned.RecordSHA256})
	sort.Slice(withCleanup.Nodes, func(i, j int) bool { return withCleanup.Nodes[i].key() < withCleanup.Nodes[j].key() })
	if !RebootCleanedOwnerBound(withCleanup, cleaned) {
		t.Fatal("cleaned binding fixture unbound")
	}
	both := c
	both.CleanedOwner = &cleaned
	both.Registration.GraphSHA256 = withCleanup.SHA256()
	both.RegistrationSHA256 = both.Registration.SHA256()
	both.OwnerSubgraphSHA256 = RebootCollectionOwnerSubgraphSHA256(withCleanup, c.ProjectID, c.MachineID)
	if both.ValidFor(withCleanup) {
		t.Fatal("version 2 command with both bound variants valid")
	}
	both.DeletedOwner = nil
	if !both.ValidFor(withCleanup) {
		t.Fatal("cleaned variant alone refused on the same graph")
	}
	// The binding's own rule: the delete operation is neither the owner nor
	// the head, whichever of the two differs.
	head := strings.Repeat("2e", 16)
	for name, b := range map[string]RebootDeletedOwnerBinding{
		"delete is owner": {OwnerOperationID: owner, HeadOperationID: head, DeleteOperationID: owner, CommandSHA256: binding.CommandSHA256, ReceiptSHA256: binding.ReceiptSHA256},
		"delete is head":  {OwnerOperationID: owner, HeadOperationID: head, DeleteOperationID: head, CommandSHA256: binding.CommandSHA256, ReceiptSHA256: binding.ReceiptSHA256},
	} {
		if b.valid() {
			t.Error("binding valid:", name)
		}
	}
	if paths := map[string]bool{RebootDeletedOwnerRecordPath(owner, owner, "intent"): true}; !RebootDeletedOwnerHasRecords(owner, paths) || RebootDeletedOwnerHasRecords(strings.Repeat("9", 32), paths) {
		t.Fatal("deletion record detection")
	}
}

func setNode(g *RecoveryGraph, path string, change func(*RecoveryGraphNode)) {
	for i := range g.Nodes {
		if g.Nodes[i].Path == path {
			change(&g.Nodes[i])
		}
	}
}
