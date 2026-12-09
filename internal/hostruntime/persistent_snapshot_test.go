package hostruntime

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func snapshotTestCommand() SnapshotCommand {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	return SnapshotCommand{Version: 1, Action: "create", OperationID: id, SnapshotID: id, ProjectID: "project", SourceMachineID: id, SourceGeneration: 1, SourceAssignmentID: id, SourceAssignmentEpoch: 1, SourceStartOperationID: id, SourceStartCommandSHA256: hash, DiskOwnerOperationID: id, SourceNodeID: "node", SourceNodeGenerationSHA256: hash, StopOperationID: strings.Repeat("c", 32), ShutdownEvidenceSHA256: hash, QualifiedProfileSHA256: hash, ArtifactPolicyID: "policy", KernelSHA256: hash, RootFSSHA256: hash, DataDiskSHA256: hash, IssuedAt: time.Unix(100, 0).UTC()}
}
func snapshotTestRecord() snapshotRecord {
	c := snapshotTestCommand()
	root := retainedDiskSeal{Bytes: 4096, SHA256: strings.Repeat("d", 64), Device: 1, Inode: 2}
	data := root
	data.Inode = 3
	return snapshotRecord{Command: c, Root: root, Data: data, Manifest: SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: SnapshotDisk{root.Bytes, root.SHA256}, Data: SnapshotDisk{data.Bytes, data.SHA256}, CreatedAt: c.IssuedAt}}
}
func TestSnapshotContractsBindPairAndDeleteSource(t *testing.T) {
	r := snapshotTestRecord()
	if !r.valid() {
		t.Fatal("fixture")
	}
	reply := snapshotResult(r.Command, r.Manifest, "ready")
	if reply.ValidateFor(r.Command) != nil {
		t.Fatal("valid capture")
	}
	c := r.Command
	c.Action = "delete"
	c.OperationID = strings.Repeat("e", 32)
	c.SnapshotManifestSHA256 = r.Manifest.SHA256()
	reply = snapshotResult(c, r.Manifest, "deleted")
	if reply.ValidateFor(c) != nil {
		t.Fatal("delete")
	}
	c.SourceMachineID = strings.Repeat("f", 32)
	reply.CommandSHA256 = c.SHA256()
	if reply.ValidateFor(c) == nil {
		t.Fatal("changed source accepted")
	}
	c = r.Command
	c.IssuedAt = c.IssuedAt.In(time.FixedZone("offset", 3600))
	if c.SHA256() != r.Command.SHA256() {
		t.Fatal("timezone changes identity")
	}
	bad := r.Manifest
	bad.Root.Bytes = 1 << 40
	if bad.Valid() {
		t.Fatal("over budget")
	}
}
func TestSnapshotLedgerRetainsUncertainChargeAndReplaysExactly(t *testing.T) {
	workspace := t.TempDir()
	dir, e := snapshotDirectory(workspace)
	if e != nil {
		t.Fatal(e)
	}
	r := snapshotTestRecord()
	if e = snapshotWrite(dir, r.Command.SnapshotID+".intent.json", r); e != nil {
		t.Fatal(e)
	}
	if e = snapshotWrite(dir, r.Command.SnapshotID+".intent.json", r); e != nil {
		t.Fatal("exact replay", e)
	}
	changed := r
	changed.Manifest.CreatedAt = changed.Manifest.CreatedAt.Add(time.Second)
	if snapshotWrite(dir, r.Command.SnapshotID+".intent.json", changed) == nil {
		t.Fatal("changed immutable record")
	}
	f := PersistentFleet{p: Profile{Workspace: workspace}}
	used, pending, e := f.snapshotUsage()
	if e != nil || used != 1 || !pending {
		t.Fatalf("uncertain charge %d %v %v", used, pending, e)
	}
	if e = os.Mkdir(filepath.Join(dir, r.Command.SnapshotID), 0700); e != nil {
		t.Fatal(e)
	}
	if e = snapshotWrite(dir, r.Command.SnapshotID+".ready.json", r); e != nil {
		t.Fatal(e)
	}
	used, pending, e = f.snapshotUsage()
	if e != nil || used != 1 || pending {
		t.Fatal("publication must keep charge", used, pending, e)
	}
	c := r.Command
	c.Action = "delete"
	c.OperationID = strings.Repeat("e", 32)
	c.SnapshotManifestSHA256 = r.Manifest.SHA256()
	if e = snapshotWrite(dir, c.SnapshotID+".delete.json", c); e != nil {
		t.Fatal(e)
	}
	used, _, e = f.snapshotUsage()
	if e != nil || used != 1 {
		t.Fatal("delete intent released charge")
	}
	if e = snapshotWrite(dir, c.SnapshotID+".deleted.json", c); e != nil {
		t.Fatal(e)
	}
	used, _, e = f.snapshotUsage()
	if e != nil || used != 0 {
		t.Fatal("terminal proof did not release")
	}
}
func TestSnapshotLegacyInitrdOmittedAndForkPayloadStable(t *testing.T) {
	p := Profile{}
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "initrd") {
		t.Fatal("legacy profile JSON changed")
	}
	normal, e := normalBootSource(p)
	if e != nil || normal.InitrdPath != "" || strings.Contains(normal.BootArgs, "ac.boot") {
		t.Fatal("legacy boot changed")
	}
	p.Initrd = &Artifact{Path: "/initrd", SHA256: strings.Repeat("a", 64)}
	normal, e = normalBootSource(p)
	if e != nil || normal.InitrdPath != "/initrd" || !strings.HasSuffix(normal.BootArgs, "ac.boot=normal") {
		t.Fatal("normal gate missing")
	}
	r := snapshotTestRecord()
	r.Command.InitrdSHA256 = p.Initrd.SHA256
	r.Manifest.Command = r.Command
	id := strings.Repeat("e", 32)
	spec := SnapshotRestoreSpec{SnapshotID: r.Command.SnapshotID, ManifestSHA256: r.Manifest.SHA256(), ProjectID: r.Command.ProjectID, OperationID: id, CommandSHA256: strings.Repeat("f", 64), NetworkMode: "isolated_no_nic", Identity: guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: r.Command.SnapshotID, MachineID: id, OperationID: id, Nonce: strings.Repeat("1", 64)}}
	rr := snapshotRestoreRecord{Spec: spec, Manifest: r.Manifest}
	if !rr.valid() {
		t.Fatal("restore fixture")
	}
	p.Workspace = t.TempDir()
	if e = snapshotWrite(p.Workspace, "restore.json", rr); e != nil {
		t.Fatal(e)
	}
	first, e := persistentBootSource(p)
	if e != nil {
		t.Fatal(e)
	}
	again, e := persistentBootSource(p)
	if e != nil || first != again || !strings.Contains(first.BootArgs, "ac.boot=fork") {
		t.Fatal("fork identity not stable")
	}
	p.Initrd.SHA256 = strings.Repeat("2", 64)
	if _, e = persistentBootSource(p); e == nil {
		t.Fatal("different gate artifact accepted")
	}
}

func TestSnapshotRestoreReferenceFencesDeleteUntilExactPreparedPair(t *testing.T) {
	workspace := t.TempDir()
	r := snapshotTestRecord()
	id := strings.Repeat("e", 32)
	spec := SnapshotRestoreSpec{SnapshotID: r.Command.SnapshotID, ManifestSHA256: r.Manifest.SHA256(), ProjectID: r.Command.ProjectID, OperationID: id, CommandSHA256: strings.Repeat("f", 64), NetworkMode: "isolated_no_nic", Identity: guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: r.Command.SnapshotID, MachineID: id, OperationID: id, Nonce: strings.Repeat("1", 64)}}
	rr := snapshotRestoreRecord{Spec: spec, Manifest: r.Manifest}
	refs := filepath.Join(workspace, "snapshot-restores")
	if e := os.Mkdir(refs, 0700); e != nil {
		t.Fatal(e)
	}
	if e := snapshotWrite(refs, id+".json", rr); e != nil {
		t.Fatal(e)
	}
	if e := snapshotRestoreReferencesAbsent(workspace, r.Command.SnapshotID); e == nil {
		t.Fatal("active clone reference ignored")
	}
	owner := filepath.Join(workspace, "fleet", id)
	if e := os.MkdirAll(owner, 0700); e != nil {
		t.Fatal(e)
	}
	if e := snapshotWrite(owner, "restore-prepared.json", rr); e != nil {
		t.Fatal(e)
	}
	if e := snapshotRestoreReferencesAbsent(workspace, r.Command.SnapshotID); e != nil {
		t.Fatal("independent prepared clone still references source", e)
	}
	rr.Spec.Identity.Nonce = strings.Repeat("2", 64)
	raw, _ := json.Marshal(rr)
	if e := os.WriteFile(filepath.Join(owner, "restore-prepared.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := snapshotRestoreReferencesAbsent(workspace, r.Command.SnapshotID); e == nil {
		t.Fatal("mismatched prepared record released reference")
	}
}
func TestSnapshotOrphanPublicationFailsClosedAndPendingOnlyFencesSource(t *testing.T) {
	workspace := t.TempDir()
	dir, e := snapshotDirectory(workspace)
	if e != nil {
		t.Fatal(e)
	}
	r := snapshotTestRecord()
	if e = os.Mkdir(filepath.Join(dir, r.Command.SnapshotID), 0700); e != nil {
		t.Fatal(e)
	}
	if e = snapshotWrite(dir, r.Command.SnapshotID+".ready.json", r); e != nil {
		t.Fatal(e)
	}
	if _, e = readSnapshots(dir); e == nil {
		t.Fatal("ready without intent accepted")
	}
	if e = snapshotWrite(dir, r.Command.SnapshotID+".intent.json", r); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(dir, r.Command.SnapshotID+".ready.json")); e != nil {
		t.Fatal(e)
	}
	f := PersistentFleet{p: Profile{Workspace: workspace}}
	pending, e := f.snapshotOwnerPending(r.Command.DiskOwnerOperationID)
	if e != nil || !pending {
		t.Fatal("source not fenced")
	}
	pending, e = f.snapshotOwnerPending(strings.Repeat("e", 32))
	if e != nil || pending {
		t.Fatal("unrelated owner fenced")
	}
}
