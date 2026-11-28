package hostruntime

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// nodeHeldGraph extends rebootFixture's graph with one ready and one deleted
// snapshot set, a released and a canceled-before-begin export reference, and
// a completed import abort (CKP-06 S1).
func nodeHeldGraph() RecoveryGraph {
	g, _, _ := rebootFixture()
	inode := uint64(100)
	node := func(kind, p string, size int64, content string) RecoveryGraphNode {
		inode++
		return RecoveryGraphNode{Kind: kind, Path: p, Identity: ObjectIdentity{1, inode}, Mode: 0600, Links: 1, Size: size, ContentSHA256: content}
	}
	ready, deleted := strings.Repeat("1", 32), strings.Repeat("2", 32)
	readyBinding := &RecoverySnapshotBinding{SnapshotID: ready, ProjectID: "project", SourceMachineID: strings.Repeat("f", 32), ManifestSHA256: strings.Repeat("3", 64), State: RecoverySnapshotReady, DiskMiB: 1}
	deletedBinding := &RecoverySnapshotBinding{SnapshotID: deleted, ProjectID: "project", SourceMachineID: strings.Repeat("9", 32), ManifestSHA256: strings.Repeat("4", 64), State: RecoverySnapshotDeleted, DiskMiB: 2}
	for _, p := range []string{ready + ".intent.json", ready + ".ready.json", ready + "/root.ext4", ready + "/data.ext4", ready + "/seals.json"} {
		n := node(recoverySnapshotKind, snapshotArtifactDirectory+"/"+p, 300, strings.Repeat("5", 64))
		n.Snapshot = readyBinding
		g.Nodes = append(g.Nodes, n)
	}
	for _, p := range []string{deleted + ".intent.json", deleted + ".ready.json", deleted + ".delete.json", deleted + ".deleted.json", deleted + "/seals.json"} {
		n := node(recoverySnapshotKind, snapshotArtifactDirectory+"/"+p, 300, strings.Repeat("6", 64))
		n.Snapshot = deletedBinding
		g.Nodes = append(g.Nodes, n)
	}
	released, canceled := strings.Repeat("7", 32), strings.Repeat("8", 32)
	releasedBinding := &RecoverySnapshotExportBinding{PublicationID: released, SnapshotID: ready, SnapshotManifestSHA256: readyBinding.ManifestSHA256, CommandSHA256: strings.Repeat("7", 64), Outcome: "verified", ReleaseSHA256: strings.Repeat("8", 64)}
	for _, member := range []string{"preparing", "prepared", "closing", "released", "seal"} {
		content := strings.Repeat("9", 64)
		if member == "released" {
			content = releasedBinding.ReleaseSHA256
		}
		n := node(recoverySnapshotExportKind, snapshotExportDirectory+"/"+released+"."+member+".json", 400, content)
		n.SnapshotExport = releasedBinding
		g.Nodes = append(g.Nodes, n)
	}
	canceledBinding := &RecoverySnapshotExportBinding{PublicationID: canceled, SnapshotID: deleted, SnapshotManifestSHA256: deletedBinding.ManifestSHA256, CommandSHA256: strings.Repeat("a", 64), Outcome: "canceled", ReleaseSHA256: strings.Repeat("b", 64)}
	n := node(recoverySnapshotExportKind, snapshotExportDirectory+"/"+canceled+".canceled-before-begin.json", 400, canceledBinding.ReleaseSHA256)
	n.SnapshotExport = canceledBinding
	g.Nodes = append(g.Nodes, n)
	abort := strings.Repeat("c", 32)
	abortBinding := &RecoveryImportAbortBinding{OperationID: abort, AbortOperationID: strings.Repeat("d", 32), AbortSHA256: strings.Repeat("c", 64), ReceiptSHA256: strings.Repeat("d", 64)}
	for _, member := range []string{"closing", "receipt"} {
		content := strings.Repeat("e", 64)
		if member == "receipt" {
			content = abortBinding.ReceiptSHA256
		}
		n := node(recoveryImportAbortKind, importAbortArtifactDirectory+"/"+abort+"."+member+".json", 500, content)
		n.ImportAbort = abortBinding
		g.Nodes = append(g.Nodes, n)
	}
	sortGraphNodes(&g)
	return g
}

func sortGraphNodes(g *RecoveryGraph) {
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
}

// cloneGraph deep-copies the nodes and their bindings.
func cloneGraph(g RecoveryGraph) RecoveryGraph {
	raw, _ := json.Marshal(g)
	var out RecoveryGraph
	if e := json.Unmarshal(raw, &out); e != nil {
		panic(e)
	}
	return out
}

func nodeAt(g *RecoveryGraph, suffix string) *RecoveryGraphNode {
	for i := range g.Nodes {
		if strings.HasSuffix(g.Nodes[i].Path, suffix) {
			return &g.Nodes[i]
		}
	}
	panic("no node " + suffix)
}

func dropNode(g *RecoveryGraph, suffix string) {
	for i := range g.Nodes {
		if strings.HasSuffix(g.Nodes[i].Path, suffix) {
			g.Nodes = append(g.Nodes[:i], g.Nodes[i+1:]...)
			return
		}
	}
	panic("no node " + suffix)
}

func TestRebootGraphNodeHeldClosedForms(t *testing.T) {
	base, _, _ := rebootFixture()
	raw, _ := json.Marshal(base)
	for _, field := range []string{`"snapshot"`, `"snapshot_export"`, `"import_abort"`} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatalf("a graph without node-held records carries %s", field)
		}
	}
	g := nodeHeldGraph()
	if !g.Valid() {
		t.Fatal("node-held closed forms refused")
	}
	raw, _ = json.Marshal(g)
	decoded, e := DecodeRecoveryGraph(bytes.NewReader(raw))
	if e != nil || decoded.SHA256() != g.SHA256() || g.SHA256() == base.SHA256() {
		t.Fatal("round trip", e)
	}
	snapshots, exports, aborts := RebootNodeHeldBindings(g)
	if len(snapshots) != 2 || len(exports) != 2 || len(aborts) != 1 || snapshots[strings.Repeat("2", 32)].State != RecoverySnapshotDeleted || exports[strings.Repeat("8", 32)].Outcome != "canceled" {
		t.Fatal("bindings", snapshots, exports, aborts)
	}
	// The released form without its optional prepared record and seal (a
	// release from preparing) is closed too.
	minimal := cloneGraph(g)
	released := strings.Repeat("7", 32)
	dropNode(&minimal, released+".prepared.json")
	dropNode(&minimal, released+".seal.json")
	if !minimal.Valid() {
		t.Fatal("release from preparing refused")
	}
	// A seal without prepared (Begin pinned it, then verification failed).
	sealed := cloneGraph(g)
	dropNode(&sealed, released+".prepared.json")
	if !sealed.Valid() {
		t.Fatal("sealed release without prepared refused")
	}
}

func TestRebootGraphNodeHeldRules(t *testing.T) {
	ready, deleted := strings.Repeat("1", 32), strings.Repeat("2", 32)
	released, canceled := strings.Repeat("7", 32), strings.Repeat("8", 32)
	abort := strings.Repeat("c", 32)
	cases := map[string]func(*RecoveryGraph){
		"kind outside directory":      func(g *RecoveryGraph) { nodeAt(g, ready+".intent.json").Path = "fleet/" + ready + ".intent.json" },
		"other kind inside directory": func(g *RecoveryGraph) { n := nodeAt(g, ready+".intent.json"); n.Kind, n.Snapshot = "intent", nil },
		"missing binding":             func(g *RecoveryGraph) { nodeAt(g, ready+".intent.json").Snapshot = nil },
		"binding on another kind":     func(g *RecoveryGraph) { g.Nodes[0].Snapshot = nodeAt(g, ready+".intent.json").Snapshot },
		"two bindings": func(g *RecoveryGraph) {
			nodeAt(g, ready+".intent.json").ImportAbort = nodeAt(g, abort+".receipt.json").ImportAbort
		},
		"export binding on snapshot": func(g *RecoveryGraph) {
			n := nodeAt(g, ready+".intent.json")
			n.Snapshot, n.SnapshotExport = nil, nodeAt(g, released+".released.json").SnapshotExport
		},
		"owner":        func(g *RecoveryGraph) { nodeAt(g, ready+".intent.json").OwnerOperationID = strings.Repeat("a", 32) },
		"mode":         func(g *RecoveryGraph) { nodeAt(g, ready+"/root.ext4").Mode = 0640 },
		"uid":          func(g *RecoveryGraph) { nodeAt(g, abort+".closing.json").UID = 1000 },
		"empty record": func(g *RecoveryGraph) { nodeAt(g, ready+".ready.json").Size = 0 },
		"record bound": func(g *RecoveryGraph) { nodeAt(g, ready+"/seals.json").Size = recoveryNodeHeldRecordMaxBytes + 1 },
		"disk bound":   func(g *RecoveryGraph) { nodeAt(g, ready+"/data.ext4").Size = 1<<40 + 1 },
		"unknown member": func(g *RecoveryGraph) {
			nodeAt(g, ready+".ready.json").Path = snapshotArtifactDirectory + "/" + ready + ".extra.json"
		},
		"unknown pair file": func(g *RecoveryGraph) {
			nodeAt(g, ready+"/seals.json").Path = snapshotArtifactDirectory + "/" + ready + "/other.ext4"
		},
		"binding names another id": func(g *RecoveryGraph) {
			b := *nodeAt(g, ready+".intent.json").Snapshot
			b.SnapshotID = deleted
			nodeAt(g, ready+".intent.json").Snapshot = &b
		},
		"bindings differ in a set": func(g *RecoveryGraph) {
			b := *nodeAt(g, ready+".ready.json").Snapshot
			b.DiskMiB++
			nodeAt(g, ready+".ready.json").Snapshot = &b
		},
		"unfinished state":        func(g *RecoveryGraph) { setSnapshotState(g, ready, "capturing") },
		"ready without disk":      func(g *RecoveryGraph) { dropNode(g, ready+"/root.ext4") },
		"ready without seals":     func(g *RecoveryGraph) { dropNode(g, ready+"/seals.json") },
		"ready as deleted":        func(g *RecoveryGraph) { setSnapshotState(g, ready, RecoverySnapshotDeleted) },
		"deleted as ready":        func(g *RecoveryGraph) { setSnapshotState(g, deleted, RecoverySnapshotReady) },
		"deleted without deleted": func(g *RecoveryGraph) { dropNode(g, deleted+".deleted.json") },
		"bad project": func(g *RecoveryGraph) {
			setSnapshot(g, ready, func(b *RecoverySnapshotBinding) { b.ProjectID = " project" })
		},
		"bad source machine": func(g *RecoveryGraph) {
			setSnapshot(g, ready, func(b *RecoverySnapshotBinding) { b.SourceMachineID = "machine" })
		},
		"zero disk": func(g *RecoveryGraph) { setSnapshot(g, ready, func(b *RecoverySnapshotBinding) { b.DiskMiB = 0 }) },
		"export without snapshot": func(g *RecoveryGraph) {
			setExport(g, released, func(b *RecoverySnapshotExportBinding) { b.SnapshotID = strings.Repeat("e", 32) })
		},
		"export manifest": func(g *RecoveryGraph) {
			setExport(g, released, func(b *RecoverySnapshotExportBinding) { b.SnapshotManifestSHA256 = strings.Repeat("4", 64) })
		},
		"canceled release digest": func(g *RecoveryGraph) {
			nodeAt(g, canceled+".canceled-before-begin.json").ContentSHA256 = strings.Repeat("0", 64)
		},
		"set bound to another id": func(g *RecoveryGraph) {
			setSnapshot(g, ready, func(b *RecoverySnapshotBinding) { b.SnapshotID = strings.Repeat("e", 32) })
		},
		"export bound to another id": func(g *RecoveryGraph) {
			setExport(g, released, func(b *RecoverySnapshotExportBinding) { b.PublicationID = strings.Repeat("e", 32) })
		},
		"export release digest": func(g *RecoveryGraph) { nodeAt(g, released+".released.json").ContentSHA256 = strings.Repeat("0", 64) },
		"export outcome": func(g *RecoveryGraph) {
			setExport(g, released, func(b *RecoverySnapshotExportBinding) { b.Outcome = "released" })
		},
		"prepared without seal":    func(g *RecoveryGraph) { dropNode(g, released+".seal.json") },
		"export without preparing": func(g *RecoveryGraph) { dropNode(g, released+".preparing.json") },
		"export without closing":   func(g *RecoveryGraph) { dropNode(g, released+".closing.json") },
		"export without released":  func(g *RecoveryGraph) { dropNode(g, released+".released.json") },
		"canceled before begin verified": func(g *RecoveryGraph) {
			setExport(g, canceled, func(b *RecoverySnapshotExportBinding) { b.Outcome = "verified" })
		},
		"canceled before begin with more": func(g *RecoveryGraph) {
			n := *nodeAt(g, canceled+".canceled-before-begin.json")
			n.Path = snapshotExportDirectory + "/" + canceled + ".preparing.json"
			n.Identity.Inode = 999
			g.Nodes = append(g.Nodes, n)
		},
		"abort without receipt": func(g *RecoveryGraph) { dropNode(g, abort+".receipt.json") },
		"abort without closing": func(g *RecoveryGraph) { dropNode(g, abort+".closing.json") },
		"abort receipt digest":  func(g *RecoveryGraph) { nodeAt(g, abort+".receipt.json").ContentSHA256 = strings.Repeat("0", 64) },
		"abort same operation": func(g *RecoveryGraph) {
			setAbort(g, abort, func(b *RecoveryImportAbortBinding) { b.AbortOperationID = abort })
		},
		"abort binding names other": func(g *RecoveryGraph) {
			setAbort(g, abort, func(b *RecoveryImportAbortBinding) { b.OperationID = strings.Repeat("e", 32) })
		},
		"edge from snapshot": func(g *RecoveryGraph) {
			addEdge(g, snapshotArtifactDirectory+"/"+ready+".intent.json", g.Nodes[0].Path)
		},
		"edge to export": func(g *RecoveryGraph) {
			addEdge(g, g.Nodes[0].Path, snapshotExportDirectory+"/"+released+".released.json")
		},
		"edge to abort": func(g *RecoveryGraph) {
			addEdge(g, g.Nodes[0].Path, importAbortArtifactDirectory+"/"+abort+".closing.json")
		},
		// A network node is the one owner kind not confined to fleet/<owner>/,
		// so only the node-held directory rule refuses it here.
		"non-held node in directory": func(g *RecoveryGraph) {
			n := ownershipNode(g)
			n.Kind, n.Path = "network", importAbortArtifactDirectory+"/"+abort+".other.json"
		},
	}
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			g := cloneGraph(nodeHeldGraph())
			cases[name](&g)
			sortGraphNodes(&g)
			if g.Valid() {
				t.Fatal("accepted")
			}
		})
	}
}

func setSnapshot(g *RecoveryGraph, id string, change func(*RecoverySnapshotBinding)) {
	b := *nodeAt(g, id+".intent.json").Snapshot
	change(&b)
	for i := range g.Nodes {
		if g.Nodes[i].Snapshot != nil && g.Nodes[i].Snapshot.SnapshotID == id {
			copied := b
			g.Nodes[i].Snapshot = &copied
		}
	}
}
func setSnapshotState(g *RecoveryGraph, id, state string) {
	setSnapshot(g, id, func(b *RecoverySnapshotBinding) { b.State = state })
}
func setExport(g *RecoveryGraph, id string, change func(*RecoverySnapshotExportBinding)) {
	var b *RecoverySnapshotExportBinding
	for i := range g.Nodes {
		if n := g.Nodes[i].SnapshotExport; n != nil && n.PublicationID == id {
			if b == nil {
				copied := *n
				change(&copied)
				b = &copied
			}
			g.Nodes[i].SnapshotExport = b
		}
	}
}
func setAbort(g *RecoveryGraph, id string, change func(*RecoveryImportAbortBinding)) {
	var b *RecoveryImportAbortBinding
	for i := range g.Nodes {
		if n := g.Nodes[i].ImportAbort; n != nil && n.OperationID == id {
			if b == nil {
				copied := *n
				change(&copied)
				b = &copied
			}
			g.Nodes[i].ImportAbort = b
		}
	}
}
func ownershipNode(g *RecoveryGraph) *RecoveryGraphNode {
	for i := range g.Nodes {
		if g.Nodes[i].Kind == "ownership" {
			return &g.Nodes[i]
		}
	}
	panic("no ownership node")
}
func addEdge(g *RecoveryGraph, from, to string) {
	g.Edges = append(g.Edges, RecoveryGraphEdge{Kind: "backing", From: from, To: to})
}
