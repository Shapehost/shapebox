//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"golang.org/x/sys/unix"
)

// inventoryNodeHeld is a retained root whose node-held records (CKP-06 S1)
// were written by the real writers: a ready snapshot, a deleted snapshot
// (Snapshot's delete path), a released export of the ready snapshot
// (BeginSnapshotExport, ReleaseSnapshotExport), a canceled-before-begin export
// of the deleted one, and a before-Begin import abort
// (AbortPublicationRestore).
type inventoryNodeHeld struct {
	q                 RecoveryInventoryRequest
	root              string
	fleet             *PersistentFleet
	source            Profile
	ready, deleted    snapshotRecord
	exported          ExportCommand
	released          ExportStatus
	canceled          ExportStatus
	abort             PublicationImportAbort
	receipt           PublicationImportAbortReceipt
	baseline          RecoveryGraph
	readyID, deleteID string
}

func newInventoryNodeHeld(t *testing.T) *inventoryNodeHeld {
	t.Helper()
	ctx := context.Background()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	baseline, e := InspectRecoveryInventory(ctx, q)
	if e != nil {
		t.Fatal("baseline", e)
	}
	r := &inventoryNodeHeld{q: q, root: q.FleetProfile.Workspace, baseline: baseline}
	// The writers' fleet: the registered root as its workspace, an empty
	// route directory of its own (no owner of the root is touched).
	routes, e := os.MkdirTemp(rebootFixtureParent(), ".node-held-routes-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(routes) })
	r.fleet = &PersistentFleet{p: Profile{Workspace: r.root}, dir: routes, limits: FleetLimits{DiskMiB: 1 << 20}}
	_, r.source, r.ready = snapshotPairFixture(t)
	r.ready.Command.SourceNodeID = q.NodeID
	r.ready.Command.QualifiedProfileSHA256 = profileHash(r.fleet.p)
	r.ready.Manifest.Command = r.ready.Command
	r.deleted = r.ready
	r.deleted.Command.SnapshotID = strings.Repeat("b", 32)
	r.deleted.Command.OperationID = strings.Repeat("b", 32)
	r.deleted.Manifest.Command = r.deleted.Command
	r.readyID, r.deleteID = r.ready.Command.SnapshotID, r.deleted.Command.SnapshotID
	for _, record := range []snapshotRecord{r.ready, r.deleted} {
		r.capture(t, record)
	}
	// Snapshot's own delete path: delete intent, pair removal, deleted.
	deletion := r.deleted.Command
	deletion.Action = "delete"
	deletion.OperationID = strings.Repeat("c", 32)
	deletion.SnapshotManifestSHA256 = r.deleted.Manifest.SHA256()
	if result, e := r.fleet.Snapshot(ctx, deletion); e != nil || result.State != "deleted" {
		t.Fatal("delete", result, e)
	}
	// A released export of the ready snapshot.
	r.exported = r.exportCommand(r.ready, strings.Repeat("1", 32), strings.Repeat("1", 32))
	if st, e := r.fleet.BeginSnapshotExport(ctx, r.exported); e != nil || st.State != "prepared" {
		t.Fatal("begin", st, e)
	}
	verified := ExportDecision{Version: 1, PublicationID: r.exported.PublicationID, OperationID: r.exported.OperationID, CommandSHA256: r.exported.SHA256(), Outcome: "verified", ManifestSHA256: strings.Repeat("9", 64)}
	if r.released, e = r.fleet.ReleaseSnapshotExport(ctx, r.exported, verified); e != nil || r.released.State != "released" {
		t.Fatal("release", r.released, e)
	}
	// A cancellation that reached the helper before Begin, for the
	// snapshot deleted since.
	c := r.exportCommand(r.deleted, strings.Repeat("2", 32), strings.Repeat("2", 32))
	canceled := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	if r.canceled, e = r.fleet.ReleaseSnapshotExport(ctx, c, canceled); e != nil || r.canceled.State != "released" {
		t.Fatal("cancel before begin", r.canceled, e)
	}
	r.abort = importTestAbort(publicationTestSpec())
	if r.receipt, e = r.fleet.AbortPublicationRestore(ctx, r.abort); e != nil {
		t.Fatal("abort", e)
	}
	return r
}

// capture publishes record's pair and writes its intent and ready records,
// as Snapshot's create path does after its source checks.
func (r *inventoryNodeHeld) capture(t *testing.T, record snapshotRecord) {
	t.Helper()
	dir, e := snapshotDirectory(r.root)
	if e != nil {
		t.Fatal(e)
	}
	if e = snapshotWrite(dir, record.Command.SnapshotID+".intent.json", record); e != nil {
		t.Fatal(e)
	}
	if e = publishSnapshotPairWithClone(context.Background(), dir, r.source, record, snapshotCopyClone); e != nil {
		t.Fatal(e)
	}
	if e = snapshotWrite(dir, record.Command.SnapshotID+".ready.json", record); e != nil {
		t.Fatal(e)
	}
}

func (r *inventoryNodeHeld) exportCommand(record snapshotRecord, publication, operation string) ExportCommand {
	m := record.Manifest
	c := exportTestCommand()
	c.PublicationID, c.OperationID = publication, operation
	c.SnapshotID = record.Command.SnapshotID
	c.ProjectID = record.Command.ProjectID
	c.NodeID = record.Command.SourceNodeID
	c.NodeGenerationSHA256 = record.Command.SourceNodeGenerationSHA256
	c.QualifiedProfileSHA256 = record.Command.QualifiedProfileSHA256
	c.SnapshotManifestSHA256 = m.SHA256()
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: m.Root.Bytes, SHA256: m.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: m.Data.Bytes, SHA256: m.Data.SHA256}}
	c.RemoteMiB = (m.Root.Bytes + m.Data.Bytes + (1 << 20) - 1) >> 20
	return c
}

func (r *inventoryNodeHeld) path(relative string) string { return filepath.Join(r.root, relative) }

func (r *inventoryNodeHeld) snapshotPath(id, member string) string {
	if strings.Contains(member, ".") && !strings.HasSuffix(member, ".json") || member == "seals.json" {
		return snapshotArtifactDirectory + "/" + id + "/" + member
	}
	return snapshotArtifactDirectory + "/" + id + "." + member + ".json"
}
func (r *inventoryNodeHeld) exportPath(id, member string) string {
	return snapshotExportDirectory + "/" + id + "." + member + ".json"
}
func (r *inventoryNodeHeld) abortPath(member string) string {
	return importAbortArtifactDirectory + "/" + r.abort.Spec.Restore.OperationID + "." + member + ".json"
}

// tree hashes every object below the class directories, with its metadata.
func (r *inventoryNodeHeld) tree(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{snapshotArtifactDirectory, snapshotExportDirectory, importAbortArtifactDirectory} {
		filepath.Walk(r.path(dir), func(name string, info os.FileInfo, e error) error {
			if e != nil {
				t.Fatal(e)
			}
			v := info.Mode().String()
			if info.Mode().IsRegular() {
				raw, e := os.ReadFile(name)
				if e != nil {
					t.Fatal(e)
				}
				sum := sha256.Sum256(raw)
				v += " " + hex.EncodeToString(sum[:])
			}
			out[name] = v
			return nil
		})
	}
	return out
}

func nodeHeldOnly(g RecoveryGraph) (held []RecoveryGraphNode, rest RecoveryGraph) {
	rest = g
	rest.Nodes = nil
	for _, n := range g.Nodes {
		if nodeHeldKind(n.Kind) {
			held = append(held, n)
		} else {
			rest.Nodes = append(rest.Nodes, n)
		}
	}
	return held, rest
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestRebootInventoryAcceptsNodeHeldArtifactsFromWriters(t *testing.T) {
	r := newInventoryNodeHeld(t)
	before := r.tree(t)
	g, e := InspectRecoveryInventory(context.Background(), r.q)
	if e != nil {
		t.Fatal(e)
	}
	if !g.Valid() || g.SHA256() == "" || g.Version != r.baseline.Version {
		t.Fatal("graph invalid or version changed")
	}
	held, rest := nodeHeldOnly(g)
	// ready: intent, ready, root.ext4, data.ext4, seals.json; deleted: intent,
	// ready, delete, deleted, seals.json; released export: preparing,
	// prepared, closing, released, seal; canceled export: one record; abort:
	// closing, receipt.
	if len(held) != 5+5+5+1+2 {
		t.Fatalf("%d node-held nodes", len(held))
	}
	// The rest of the graph is the root without the class: nothing else is
	// added or bound.
	if rebootHash("graph", rest) != rebootHash("graph", r.baseline) {
		t.Fatal("node-held records changed the rest of the graph")
	}
	for _, edge := range g.Edges {
		if nodeHeldPath(edge.From) || nodeHeldPath(edge.To) {
			t.Fatal("edge reaches a node-held record", edge)
		}
	}
	snapshots, exports, aborts := RebootNodeHeldBindings(g)
	wantReady := RecoverySnapshotBinding{SnapshotID: r.readyID, ProjectID: r.ready.Command.ProjectID, SourceMachineID: r.ready.Command.SourceMachineID, ManifestSHA256: r.ready.Manifest.SHA256(), State: RecoverySnapshotReady, DiskMiB: 1}
	wantDeleted := wantReady
	wantDeleted.SnapshotID, wantDeleted.ManifestSHA256, wantDeleted.State = r.deleteID, r.deleted.Manifest.SHA256(), RecoverySnapshotDeleted
	if len(snapshots) != 2 || snapshots[r.readyID] != wantReady || snapshots[r.deleteID] != wantDeleted {
		t.Fatalf("snapshot bindings %+v", snapshots)
	}
	// The control plane stores sha256(json(status)) of the status the node
	// reports, which is the helper's terminal record byte for byte.
	releasedRaw, _ := json.Marshal(r.released)
	canceledRaw, _ := json.Marshal(r.canceled)
	if b := exports[r.exported.PublicationID]; b.Outcome != "verified" || b.SnapshotID != r.readyID || b.CommandSHA256 != r.exported.SHA256() || b.ReleaseSHA256 != digest(releasedRaw) || b.SnapshotManifestSHA256 != wantReady.ManifestSHA256 {
		t.Fatalf("released export binding %+v", b)
	}
	if b := exports[strings.Repeat("2", 32)]; b.Outcome != "canceled" || b.SnapshotID != r.deleteID || b.ReleaseSHA256 != digest(canceledRaw) || len(exports) != 2 {
		t.Fatalf("canceled export binding %+v", b)
	}
	receiptRaw, _ := json.Marshal(r.receipt)
	if b := aborts[r.abort.Spec.Restore.OperationID]; len(aborts) != 1 || b.AbortOperationID != r.abort.AbortOperationID || b.AbortSHA256 != r.abort.SHA256() || b.ReceiptSHA256 != digest(receiptRaw) {
		t.Fatalf("abort binding %+v", b)
	}
	for _, n := range held {
		if n.OwnerOperationID != "" || n.Manifest != nil || n.Route != nil || n.Transition != nil || n.UID != 0 || n.Mode != 0600 {
			t.Fatalf("node-held node binds more than its record: %+v", n)
		}
	}
	// Inspection changes no byte, and replays nothing.
	if after := r.tree(t); len(after) != len(before) {
		t.Fatal("inspection changed the class directories")
	} else {
		for name, v := range before {
			if after[name] != v {
				t.Fatal("inspection changed", name)
			}
		}
	}
	// The live readers agree: every state the inventory accepts, the
	// writers' own readers read as terminal.
	states, e := readSnapshots(r.path(snapshotArtifactDirectory))
	if e != nil || !states[r.readyID].Ready || !states[r.deleteID].Deleted {
		t.Fatal("live snapshot reader", e)
	}
	refs, e := readExports(r.root)
	if e != nil || refs[r.exported.PublicationID].State != "released" || refs[strings.Repeat("2", 32)].State != "released" {
		t.Fatal("live export reader", e)
	}
	aborted, e := readPublicationImportAborts(r.root)
	if e != nil || aborted[r.abort.Spec.Restore.OperationID].Receipt == nil {
		t.Fatal("live abort reader", e)
	}
}

// Each writer creates its directory before its first record.
func TestRebootInventoryAcceptsEmptyNodeHeldDirectories(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	baseline, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = snapshotDirectory(q.FleetProfile.Workspace); e != nil {
		t.Fatal(e)
	}
	if _, e = exportDirectory(q.FleetProfile.Workspace, true); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(q.FleetProfile.Workspace, importAbortArtifactDirectory), 0700); e != nil {
		t.Fatal(e)
	}
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || g.SHA256() != baseline.SHA256() {
		t.Fatal("empty class directories", e)
	}
}

// unfinished snapshot, export and abort states the writers leave.
func TestRebootInventoryRefusesUnfinishedNodeHeldArtifacts(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		change func(*testing.T, *inventoryNodeHeld) string
		reason string
	}{
		"capture without ready": {func(t *testing.T, r *inventoryNodeHeld) string {
			record := r.ready
			record.Command.SnapshotID = strings.Repeat("c", 32)
			record.Manifest.Command = record.Command
			if e := snapshotWrite(r.path(snapshotArtifactDirectory), record.Command.SnapshotID+".intent.json", record); e != nil {
				t.Fatal(e)
			}
			return r.snapshotPath(record.Command.SnapshotID, "intent")
		}, RecoveryRefusalUnfinishedSnapshot},
		"capture with partial pair": {func(t *testing.T, r *inventoryNodeHeld) string {
			record := r.ready
			record.Command.SnapshotID = strings.Repeat("c", 32)
			record.Manifest.Command = record.Command
			dir := r.path(snapshotArtifactDirectory)
			if e := snapshotWrite(dir, record.Command.SnapshotID+".intent.json", record); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(filepath.Join(dir, record.Command.SnapshotID), 0700); e != nil {
				t.Fatal(e)
			}
			return r.snapshotPath(record.Command.SnapshotID, "intent")
		}, RecoveryRefusalUnfinishedSnapshot},
		"delete without deleted": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.deleteID, "deleted"))
			return r.snapshotPath(r.deleteID, "delete")
		}, RecoveryRefusalUnfinishedSnapshot},
		"poisoned ready": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.truncate(t, r.snapshotPath(r.readyID, "ready"), 0)
			return r.snapshotPath(r.readyID, "ready")
		}, RecoveryRefusalUnfinishedSnapshot},
		"torn intent": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.truncate(t, r.snapshotPath(r.readyID, "intent"), 20)
			return r.snapshotPath(r.readyID, "intent")
		}, RecoveryRefusalUnfinishedSnapshot},
		"begin without release": {func(t *testing.T, r *inventoryNodeHeld) string {
			c := r.exportCommand(r.ready, strings.Repeat("3", 32), strings.Repeat("3", 32))
			if st, e := r.fleet.BeginSnapshotExport(ctx, c); e != nil || st.State != "prepared" {
				t.Fatal(st, e)
			}
			return r.exportPath(c.PublicationID, "prepared")
		}, RecoveryRefusalUnfinishedPublication},
		"preparing only": {func(t *testing.T, r *inventoryNodeHeld) string {
			c := r.exportCommand(r.ready, strings.Repeat("3", 32), strings.Repeat("3", 32))
			if e := writeExport(r.root, ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}); e != nil {
				t.Fatal(e)
			}
			return r.exportPath(c.PublicationID, "preparing")
		}, RecoveryRefusalUnfinishedPublication},
		"closing without released": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.exportPath(r.exported.PublicationID, "released"))
			return r.exportPath(r.exported.PublicationID, "closing")
		}, RecoveryRefusalUnfinishedPublication},
		"poisoned released": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.truncate(t, r.exportPath(r.exported.PublicationID, "released"), 0)
			return r.exportPath(r.exported.PublicationID, "released")
		}, RecoveryRefusalUnfinishedPublication},
		"abort without receipt": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.abortPath("receipt"))
			return r.abortPath("closing")
		}, RecoveryRefusalUnfinishedPublicationImport},
		"torn receipt": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.truncate(t, r.abortPath("receipt"), 10)
			return r.abortPath("receipt")
		}, RecoveryRefusalUnfinishedPublicationImport},
	}
	runNodeHeldRefusals(t, cases)
}

func TestRebootInventoryRefusesTamperedNodeHeldArtifacts(t *testing.T) {
	cases := map[string]struct {
		change func(*testing.T, *inventoryNodeHeld) string
		reason string
	}{
		"snapshot directory mode": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.chmod(t, snapshotArtifactDirectory, 0750)
			return snapshotArtifactDirectory
		}, RecoveryRefusalSnapshotRecord},
		"snapshot directory owner": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.chown(t, snapshotArtifactDirectory, 1000)
			return snapshotArtifactDirectory
		}, RecoveryRefusalSnapshotRecord},
		"pair directory mode": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.chmod(t, snapshotArtifactDirectory+"/"+r.readyID, 0750)
			return snapshotArtifactDirectory + "/" + r.readyID
		}, RecoveryRefusalSnapshotRecord},
		"nested directory": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := snapshotArtifactDirectory + "/" + r.readyID + "/nested"
			r.mkdir(t, name)
			return name
		}, RecoveryRefusalSnapshotRecord},
		"foreign directory": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := snapshotArtifactDirectory + "/staging"
			r.mkdir(t, name)
			return name
		}, RecoveryRefusalSnapshotRecord},
		"pair directory without records": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := snapshotArtifactDirectory + "/" + strings.Repeat("c", 32)
			r.mkdir(t, name)
			return name
		}, RecoveryRefusalSnapshotRecord},
		// A socket is the walk's capturable special object; the class admits
		// none (a symlink the walk refuses itself).
		"socket": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := snapshotArtifactDirectory + "/" + r.readyID + "/data.sock"
			if e := unix.Mknod(r.path(name), unix.S_IFSOCK|0600, 0); e != nil {
				t.Fatal(e)
			}
			return name
		}, RecoveryRefusalSnapshotRecord},
		"unknown record": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := snapshotArtifactDirectory + "/" + r.readyID + ".extra.json"
			r.write(t, name, []byte("{}"))
			return name
		}, RecoveryRefusalSnapshotRecord},
		"ready without intent": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.readyID, "intent"))
			return r.snapshotPath(r.readyID, "ready")
		}, RecoveryRefusalSnapshotRecord},
		"record mode": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.chmod(t, r.snapshotPath(r.readyID, "intent"), 0640)
			return r.snapshotPath(r.readyID, "intent")
		}, RecoveryRefusalSnapshotRecord},
		"indented intent": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.reencode(t, r.snapshotPath(r.readyID, "intent"), &snapshotRecord{}, true)
			return r.snapshotPath(r.readyID, "intent")
		}, RecoveryRefusalSnapshotRecord},
		"ready differs from intent": {func(t *testing.T, r *inventoryNodeHeld) string {
			changed := r.ready
			changed.Manifest.CreatedAt = changed.Manifest.CreatedAt.Add(1)
			r.writeJSON(t, r.snapshotPath(r.readyID, "ready"), changed)
			return r.snapshotPath(r.readyID, "ready")
		}, RecoveryRefusalSnapshotRecord},
		"intent of another node": {func(t *testing.T, r *inventoryNodeHeld) string {
			changed := r.ready
			changed.Command.SourceNodeID = "other"
			changed.Manifest.Command = changed.Command
			r.writeJSON(t, r.snapshotPath(r.readyID, "intent"), changed)
			r.writeJSON(t, r.snapshotPath(r.readyID, "ready"), changed)
			return r.snapshotPath(r.readyID, "intent")
		}, RecoveryRefusalSnapshotRecord},
		"intent named for another snapshot": {func(t *testing.T, r *inventoryNodeHeld) string {
			changed := r.ready
			changed.Command.SnapshotID = strings.Repeat("c", 32)
			changed.Manifest.Command = changed.Command
			r.writeJSON(t, r.snapshotPath(r.readyID, "intent"), changed)
			return r.snapshotPath(r.readyID, "intent")
		}, RecoveryRefusalSnapshotRecord},
		"deleted without delete": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.deleteID, "delete"))
			return r.snapshotPath(r.deleteID, "deleted")
		}, RecoveryRefusalSnapshotRecord},
		"delete of another manifest": {func(t *testing.T, r *inventoryNodeHeld) string {
			var c SnapshotCommand
			r.decode(t, r.snapshotPath(r.deleteID, "delete"), &c)
			c.SnapshotManifestSHA256 = strings.Repeat("0", 64)
			r.writeJSON(t, r.snapshotPath(r.deleteID, "delete"), c)
			r.writeJSON(t, r.snapshotPath(r.deleteID, "deleted"), c)
			return r.snapshotPath(r.deleteID, "delete")
		}, RecoveryRefusalSnapshotRecord},
		// Review of #806: Snapshot deletes only under its intent's own
		// source (sameSnapshotSource).
		"delete of another source": {func(t *testing.T, r *inventoryNodeHeld) string {
			var c SnapshotCommand
			r.decode(t, r.snapshotPath(r.deleteID, "delete"), &c)
			c.SourceMachineID = strings.Repeat("9", 32)
			if !c.Valid() {
				t.Fatal("tampered delete invalid")
			}
			r.writeJSON(t, r.snapshotPath(r.deleteID, "delete"), c)
			r.writeJSON(t, r.snapshotPath(r.deleteID, "deleted"), c)
			return r.snapshotPath(r.deleteID, "delete")
		}, RecoveryRefusalSnapshotRecord},
		// The deleted form keeps seals.json without disks, so only the seal
		// rule binds it (publishSnapshotPair never seals inode 0).
		"deleted seals without inode": {func(t *testing.T, r *inventoryNodeHeld) string {
			var p snapshotPairSeal
			r.decode(t, r.snapshotPath(r.deleteID, "seals.json"), &p)
			p.Data.Inode = 0
			r.writeJSON(t, r.snapshotPath(r.deleteID, "seals.json"), p)
			return r.snapshotPath(r.deleteID, "seals.json")
		}, RecoveryRefusalSnapshotRecord},
		"delete before ready": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.deleteID, "ready"))
			return r.snapshotPath(r.deleteID, "delete")
		}, RecoveryRefusalSnapshotRecord},
		"ready without seals": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.readyID, "seals.json"))
			return snapshotArtifactDirectory + "/" + r.readyID
		}, RecoveryRefusalSnapshotRecord},
		"deleted without seals": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.deleteID, "seals.json"))
			return snapshotArtifactDirectory + "/" + r.deleteID
		}, RecoveryRefusalSnapshotRecord},
		"seals of another inode": {func(t *testing.T, r *inventoryNodeHeld) string {
			var p snapshotPairSeal
			r.decode(t, r.snapshotPath(r.readyID, "seals.json"), &p)
			p.Root.Inode++
			r.writeJSON(t, r.snapshotPath(r.readyID, "seals.json"), p)
			return r.snapshotPath(r.readyID, "root.ext4")
		}, RecoveryRefusalSnapshotRecord},
		"seals of another manifest": {func(t *testing.T, r *inventoryNodeHeld) string {
			var p snapshotPairSeal
			r.decode(t, r.snapshotPath(r.readyID, "seals.json"), &p)
			p.ManifestSHA256 = strings.Repeat("0", 64)
			r.writeJSON(t, r.snapshotPath(r.readyID, "seals.json"), p)
			return r.snapshotPath(r.readyID, "seals.json")
		}, RecoveryRefusalSnapshotRecord},
		"disk replaced": {func(t *testing.T, r *inventoryNodeHeld) string {
			// Same bytes, a new inode: written beside the original, then
			// renamed over it.
			name := r.snapshotPath(r.readyID, "root.ext4")
			if e := os.WriteFile(r.path(name+".new"), r.read(t, name), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(r.path(name+".new"), r.path(name)); e != nil {
				t.Fatal(e)
			}
			return name
		}, RecoveryRefusalSnapshotRecord},
		"disk changed": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.snapshotPath(r.readyID, "data.ext4")
			f, e := os.OpenFile(r.path(name), os.O_WRONLY, 0)
			if e != nil {
				t.Fatal(e)
			}
			f.WriteAt([]byte{0xff}, 0)
			f.Close()
			return name
		}, RecoveryRefusalSnapshotRecord},
		"disk mode": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.snapshotPath(r.readyID, "data.ext4")
			r.chmod(t, name, 0640)
			return name
		}, RecoveryRefusalSnapshotRecord},
		"ready without disk": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.snapshotPath(r.readyID, "root.ext4"))
			return snapshotArtifactDirectory + "/" + r.readyID
		}, RecoveryRefusalSnapshotRecord},
		"deleted with disk": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.snapshotPath(r.deleteID, "root.ext4")
			r.write(t, name, []byte{1, 2, 3, 4})
			return name
		}, RecoveryRefusalSnapshotRecord},
		"snapshot bound": {func(t *testing.T, r *inventoryNodeHeld) string {
			for i := 0; i < 511; i++ {
				r.write(t, snapshotArtifactDirectory+"/"+strings.Repeat("0", 29)+threeHex(i)+".intent.json", []byte("{}"))
			}
			return snapshotArtifactDirectory
		}, RecoveryRefusalSnapshotRecord},

		"export directory mode": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.chmod(t, snapshotExportDirectory, 0750)
			return snapshotExportDirectory
		}, RecoveryRefusalSnapshotExportRecord},
		"export subdirectory": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := snapshotExportDirectory + "/" + r.exported.PublicationID
			r.mkdir(t, name)
			return name
		}, RecoveryRefusalSnapshotExportRecord},
		"export unknown record": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.exportPath(r.exported.PublicationID, "verified")
			r.write(t, name, []byte("{}"))
			return name
		}, RecoveryRefusalSnapshotExportRecord},
		"released without closing": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.exportPath(r.exported.PublicationID, "closing"))
			return r.exportPath(r.exported.PublicationID, "released")
		}, RecoveryRefusalSnapshotExportRecord},
		"released without preparing": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.exportPath(r.exported.PublicationID, "preparing"))
			return r.exportPath(r.exported.PublicationID, "closing")
		}, RecoveryRefusalSnapshotExportRecord},
		"prepared without seal": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.exportPath(r.exported.PublicationID, "seal"))
			return r.exportPath(r.exported.PublicationID, "prepared")
		}, RecoveryRefusalSnapshotExportRecord},
		"seal of another pair": {func(t *testing.T, r *inventoryNodeHeld) string {
			var seal exportSeal
			r.decode(t, r.exportPath(r.exported.PublicationID, "seal"), &seal)
			seal.Data.Inode++
			r.writeJSON(t, r.exportPath(r.exported.PublicationID, "seal"), seal)
			return r.exportPath(r.exported.PublicationID, "seal")
		}, RecoveryRefusalSnapshotExportRecord},
		"released decision differs": {func(t *testing.T, r *inventoryNodeHeld) string {
			changed := r.released
			d := *changed.Decision
			d.ManifestSHA256 = strings.Repeat("8", 64)
			changed.Decision = &d
			r.writeJSON(t, r.exportPath(r.exported.PublicationID, "released"), changed)
			return r.exportPath(r.exported.PublicationID, "released")
		}, RecoveryRefusalSnapshotExportRecord},
		"export of an unknown snapshot": {func(t *testing.T, r *inventoryNodeHeld) string {
			other := r.ready
			other.Command.SnapshotID = strings.Repeat("c", 32)
			other.Manifest.Command = other.Command
			c := r.exportCommand(other, strings.Repeat("3", 32), strings.Repeat("3", 32))
			d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
			if _, e := r.fleet.ReleaseSnapshotExport(context.Background(), c, d); e != nil {
				t.Fatal(e)
			}
			return r.exportPath(c.PublicationID, "canceled-before-begin")
		}, RecoveryRefusalSnapshotExportRecord},
		"export of another generation": {func(t *testing.T, r *inventoryNodeHeld) string {
			for _, member := range []string{"preparing", "prepared", "closing", "released"} {
				var st ExportStatus
				r.decode(t, r.exportPath(r.exported.PublicationID, member), &st)
				st.Command.NodeGenerationSHA256 = strings.Repeat("0", 64)
				st.CommandSHA256 = st.Command.SHA256()
				if st.Decision != nil {
					d := *st.Decision
					d.CommandSHA256 = st.CommandSHA256
					st.Decision = &d
				}
				r.writeJSON(t, r.exportPath(r.exported.PublicationID, member), st)
			}
			return r.exportPath(r.exported.PublicationID, "preparing")
		}, RecoveryRefusalSnapshotExportRecord},
		// Review of #806: BeginSnapshotExport binds the command to the
		// snapshot's own node and project.
		"export of another node": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.rewriteExport(t, func(c *ExportCommand) { c.NodeID = "other-node" })
			return r.exportPath(r.exported.PublicationID, "preparing")
		}, RecoveryRefusalSnapshotExportRecord},
		"export of another project": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.rewriteExport(t, func(c *ExportCommand) { c.ProjectID, c.Source.ProjectID = "other-project", "other-project" })
			return r.exportPath(r.exported.PublicationID, "preparing")
		}, RecoveryRefusalSnapshotExportRecord},
		// The same disks under another manifest digest: only the manifest
		// binding refuses it (the graph's set rule would refuse it untyped).
		"export of another manifest": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.exportPath(strings.Repeat("2", 32), "canceled-before-begin")
			st := r.canceled
			st.Command.SnapshotManifestSHA256 = strings.Repeat("0", 64)
			st.Command.Source.SourceManifestSHA256 = st.Command.SnapshotManifestSHA256
			st.CommandSHA256 = st.Command.SHA256()
			d := *st.Decision
			d.CommandSHA256 = st.CommandSHA256
			st.Decision = &d
			if !st.ValidFor(st.Command) {
				t.Fatal("tampered status invalid")
			}
			r.writeJSON(t, name, st)
			return name
		}, RecoveryRefusalSnapshotExportRecord},
		"later phase of another command": {func(t *testing.T, r *inventoryNodeHeld) string {
			for _, member := range []string{"closing", "released"} {
				var st ExportStatus
				r.decode(t, r.exportPath(r.exported.PublicationID, member), &st)
				st.Command.BackendID = "other"
				st.CommandSHA256 = st.Command.SHA256()
				d := *st.Decision
				d.CommandSHA256 = st.CommandSHA256
				st.Decision = &d
				r.writeJSON(t, r.exportPath(r.exported.PublicationID, member), st)
			}
			return r.exportPath(r.exported.PublicationID, "closing")
		}, RecoveryRefusalSnapshotExportRecord},
		"canceled before begin with another phase": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.exportPath(strings.Repeat("2", 32), "closing")
			r.write(t, name, r.read(t, r.exportPath(strings.Repeat("2", 32), "canceled-before-begin")))
			return name
		}, RecoveryRefusalSnapshotExportRecord},
		"operation reused": {func(t *testing.T, r *inventoryNodeHeld) string {
			c := r.exportCommand(r.ready, strings.Repeat("3", 32), r.exported.OperationID)
			st := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}}
			name := r.exportPath(c.PublicationID, "canceled-before-begin")
			r.writeJSON(t, name, st)
			return name
		}, RecoveryRefusalSnapshotExportRecord},

		"abort directory mode": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.chmod(t, importAbortArtifactDirectory, 0750)
			return importAbortArtifactDirectory
		}, RecoveryRefusalImportAbortRecord},
		"abort subdirectory": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := importAbortArtifactDirectory + "/" + r.abort.Spec.Restore.OperationID
			r.mkdir(t, name)
			return name
		}, RecoveryRefusalImportAbortRecord},
		"receipt without closing": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.remove(t, r.abortPath("closing"))
			return r.abortPath("receipt")
		}, RecoveryRefusalImportAbortRecord},
		"receipt of another abort": {func(t *testing.T, r *inventoryNodeHeld) string {
			changed := r.receipt
			changed.Abort.AbortOperationID = strings.Repeat("8", 32)
			r.writeJSON(t, r.abortPath("receipt"), changed)
			return r.abortPath("receipt")
		}, RecoveryRefusalImportAbortRecord},
		"indented closing": {func(t *testing.T, r *inventoryNodeHeld) string {
			r.reencode(t, r.abortPath("closing"), &PublicationImportAbort{}, true)
			return r.abortPath("closing")
		}, RecoveryRefusalImportAbortRecord},
		"abort operation reused": {func(t *testing.T, r *inventoryNodeHeld) string {
			id := strings.Repeat("f", 32)
			a := r.abort
			a.Spec.Restore.OperationID = id
			a.Spec.Restore.Identity.MachineID, a.Spec.Restore.Identity.OperationID = id, id
			receipt := r.receipt
			receipt.Abort = a
			if !a.ValidFor(a.Spec) || !receipt.ValidFor(a) {
				t.Fatal("second abort invalid")
			}
			name := importAbortArtifactDirectory + "/" + id + ".closing.json"
			r.writeJSON(t, name, a)
			r.writeJSON(t, importAbortArtifactDirectory+"/"+id+".receipt.json", receipt)
			return name
		}, RecoveryRefusalImportAbortRecord},
		"abort unknown record": {func(t *testing.T, r *inventoryNodeHeld) string {
			name := r.abortPath("drained")
			r.write(t, name, []byte("{}"))
			return name
		}, RecoveryRefusalImportAbortRecord},
	}
	runNodeHeldRefusals(t, cases)
}

func threeHex(i int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[i>>8&15], digits[i>>4&15], digits[i&15]})
}

func runNodeHeldRefusals(t *testing.T, cases map[string]struct {
	change func(*testing.T, *inventoryNodeHeld) string
	reason string
}) {
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := cases[name]
		t.Run(name, func(t *testing.T) {
			r := newInventoryNodeHeld(t)
			if _, e := InspectRecoveryInventory(context.Background(), r.q); e != nil {
				t.Fatal("fixture refused", e)
			}
			at := c.change(t, r)
			_, e := InspectRecoveryInventory(context.Background(), r.q)
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("not refused: %v", e)
			}
			if refusal.Reason != c.reason || refusal.Path != at {
				t.Fatalf("refusal %q at %q, want %q at %q", refusal.Reason, refusal.Path, c.reason, at)
			}
		})
	}
}

// rewriteExport rewrites every state record of the released export under a
// changed command, consistently, so only the command's own binding differs.
func (r *inventoryNodeHeld) rewriteExport(t *testing.T, change func(*ExportCommand)) {
	t.Helper()
	for _, member := range []string{"preparing", "prepared", "closing", "released"} {
		var st ExportStatus
		r.decode(t, r.exportPath(r.exported.PublicationID, member), &st)
		change(&st.Command)
		st.CommandSHA256 = st.Command.SHA256()
		if st.Decision != nil {
			d := *st.Decision
			d.CommandSHA256 = st.CommandSHA256
			st.Decision = &d
		}
		if !st.ValidFor(st.Command) {
			t.Fatal("tampered export invalid", member)
		}
		r.writeJSON(t, r.exportPath(r.exported.PublicationID, member), st)
	}
	var seal exportSeal
	r.decode(t, r.exportPath(r.exported.PublicationID, "seal"), &seal)
	var st ExportStatus
	r.decode(t, r.exportPath(r.exported.PublicationID, "preparing"), &st)
	seal.CommandSHA256 = st.CommandSHA256
	r.writeJSON(t, r.exportPath(r.exported.PublicationID, "seal"), seal)
}

func (r *inventoryNodeHeld) remove(t *testing.T, name string) {
	t.Helper()
	if e := os.Remove(r.path(name)); e != nil {
		t.Fatal(e)
	}
}
func (r *inventoryNodeHeld) truncate(t *testing.T, name string, size int64) {
	t.Helper()
	if e := os.Truncate(r.path(name), size); e != nil {
		t.Fatal(e)
	}
}
func (r *inventoryNodeHeld) chmod(t *testing.T, name string, mode os.FileMode) {
	t.Helper()
	if e := os.Chmod(r.path(name), mode); e != nil {
		t.Fatal(e)
	}
}
func (r *inventoryNodeHeld) chown(t *testing.T, name string, uid int) {
	t.Helper()
	if e := os.Chown(r.path(name), uid, uid); e != nil {
		t.Fatal(e)
	}
}
func (r *inventoryNodeHeld) mkdir(t *testing.T, name string) {
	t.Helper()
	if e := os.Mkdir(r.path(name), 0700); e != nil {
		t.Fatal(e)
	}
}
func (r *inventoryNodeHeld) read(t *testing.T, name string) []byte {
	t.Helper()
	raw, e := os.ReadFile(r.path(name))
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// write replaces name with raw as a fresh root-owned 0600 object.
func (r *inventoryNodeHeld) write(t *testing.T, name string, raw []byte) {
	t.Helper()
	os.Remove(r.path(name))
	if e := os.WriteFile(r.path(name), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func (r *inventoryNodeHeld) writeJSON(t *testing.T, name string, v any) {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	r.write(t, name, raw)
}
func (r *inventoryNodeHeld) decode(t *testing.T, name string, v any) {
	t.Helper()
	if e := json.Unmarshal(r.read(t, name), v); e != nil {
		t.Fatal(e)
	}
}

// reencode rewrites a record as an alternative encoding of the same value.
func (r *inventoryNodeHeld) reencode(t *testing.T, name string, v any, indent bool) {
	t.Helper()
	r.decode(t, name, v)
	raw, e := json.MarshalIndent(v, "", " ")
	if e != nil || !indent {
		t.Fatal(e)
	}
	if bytes.Equal(raw, r.read(t, name)) {
		t.Fatal("re-encoding is identical")
	}
	r.write(t, name, raw)
}
