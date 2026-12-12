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
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestbootstrap"
)

// inventoryRestore is a retained root with one restored owner (CKP-06 R1)
// whose records were written by the real writers: RestoreSnapshot's record
// writes (snapshotWrite of the reference, restore.json and
// restore-prepared.json) or a publication import through
// BeginPublicationRestore and SealPublicationRestore, with the owner's
// started runtime of inventoryFixture beside them.
type inventoryRestore struct {
	q      RecoveryInventoryRequest
	add    func(string, string, uint32) PersistentOwnership
	root   string
	owner  string
	base   string // root-relative fleet/<owner>/
	mp     Profile
	fleet  *PersistentFleet
	record snapshotRestoreRecord
	spec   PublicationRestoreSpec
}

// inventoryRestoreDisk is the content inventoryFixture writes into each
// retained disk; the restored manifest names it.
var inventoryRestoreDisk = []byte("retained-disk")

func newInventoryRestore(t *testing.T) *inventoryRestore {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	r := &inventoryRestore{q: q, add: add, root: q.FleetProfile.Workspace, owner: owner, base: "fleet/" + owner + "/"}
	pin := q.FleetProfile.Kernel.SHA256
	sum := sha256.Sum256(inventoryRestoreDisk)
	disk := hex.EncodeToString(sum[:])
	c := snapshotTestCommand()
	c.SnapshotID, c.OperationID = strings.Repeat("7", 32), strings.Repeat("7", 32)
	c.InitrdSHA256, c.KernelSHA256, c.RootFSSHA256, c.DataDiskSHA256 = pin, pin, pin, pin
	c.RuntimeProfile = cloneRuntimeProfile(q.FleetProfile.RuntimeProfile)
	c.RuntimeProfileSHA256 = q.FleetProfile.RuntimeProfileSHA256
	m := SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: SnapshotDisk{int64(len(inventoryRestoreDisk)), disk}, Data: SnapshotDisk{int64(len(inventoryRestoreDisk)), disk}, CreatedAt: c.IssuedAt}
	spec := SnapshotRestoreSpec{SnapshotID: c.SnapshotID, ManifestSHA256: m.SHA256(), ProjectID: c.ProjectID, OperationID: owner, CommandSHA256: strings.Repeat("b", 64), NetworkMode: "isolated_no_nic", RuntimeProfile: cloneRuntimeProfile(q.FleetProfile.RuntimeProfile), Identity: guestbootstrap.RestoreIdentity{Version: guestbootstrap.Version, SnapshotID: c.SnapshotID, MachineID: strings.Repeat("e", 32), OperationID: owner, Nonce: strings.Repeat("1", 64)}}
	r.record = snapshotRestoreRecord{Spec: spec, Manifest: m}
	if !r.record.valid() {
		t.Fatal("restore fixture")
	}
	r.spec = PublicationRestoreSpec{Restore: spec, Source: PublicationRestoreSource{PublicationID: strings.Repeat("2", 32), PublicationManifestSHA256: strings.Repeat("3", 64), BackendID: "local-lab", BackendConfigSHA256: strings.Repeat("4", 64), BackendScope: "local", Snapshot: m}}
	if !r.spec.Valid() {
		t.Fatal("import fixture")
	}
	r.mp = q.FleetProfile
	r.mp.Workspace = filepath.Join(r.root, "fleet", owner)
	r.mp.UID, r.mp.GID = 65536, 65536
	r.mp.PersistentNetworkMode = "isolated_no_nic"
	r.fleet = &PersistentFleet{p: q.FleetProfile, dir: filepath.Join(r.root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{owner: {p: r.mp}}}
	return r
}

// route writes the owner's restore route, as both writers do first.
func (r *inventoryRestore) route(t *testing.T) {
	t.Helper()
	shape := r.q.FleetProfile.RuntimeProfile
	v := fleetEntry{RuntimeProfile: shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Owner: r.owner, OperationID: r.owner, CommandSHA256: r.record.Spec.CommandSHA256, ProfileSHA256: profileHash(r.q.FleetProfile), NetworkMode: "isolated_no_nic", RuntimeUID: 65536, RuntimeGID: 65536, RestoreManifestSHA256: r.record.Spec.ManifestSHA256}
	inventoryJSON(t, r.root, "fleet/"+r.owner+".json", v)
	if e := os.MkdirAll(r.mp.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
}

// started gives the owner its started runtime (inventoryFixture's add, which
// writes the retained disks in place) and keeps the restore route.
func (r *inventoryRestore) started(t *testing.T) PersistentOwnership {
	t.Helper()
	p := r.add(r.owner, r.owner, 65536)
	r.route(t)
	return p
}

// snapshotRestore writes RestoreSnapshot's records up to stop: "route",
// "reference", "restore" (restore.json, before the clone) or "prepared".
func (r *inventoryRestore) snapshotRestore(t *testing.T, stop string) {
	t.Helper()
	r.route(t)
	if stop == "route" {
		return
	}
	refs := filepath.Join(r.root, snapshotRestoreDirectory)
	if e := os.Mkdir(refs, 0700); e != nil && !os.IsExist(e) {
		t.Fatal(e)
	}
	if e := snapshotWrite(refs, r.owner+".json", r.record); e != nil {
		t.Fatal(e)
	}
	if stop == "reference" {
		return
	}
	if e := snapshotWrite(r.mp.Workspace, restoreMarkerName, r.record); e != nil {
		t.Fatal(e)
	}
	if stop == "restore" {
		return
	}
	if e := snapshotWrite(r.mp.Workspace, restorePreparedMarkerName, r.record); e != nil {
		t.Fatal(e)
	}
}

// importBegin runs BeginPublicationRestore on the owner's existing restore
// route (no admission), stopping at boundary if it is set.
func (r *inventoryRestore) importBegin(t *testing.T, boundary string) {
	t.Helper()
	r.route(t)
	var stop func(string) error
	if boundary != "" {
		stop = func(point string) error {
			if point == boundary {
				return errors.New("crash at " + point)
			}
			return nil
		}
	}
	_, e := r.fleet.beginPublicationRestore(context.Background(), r.spec, stop)
	if (e != nil) != (boundary != "") {
		t.Fatal("begin", boundary, e)
	}
}

// importSealed runs a full import: Begin, the started runtime written into
// the allocated disks, then SealPublicationRestore with publish.
func (r *inventoryRestore) importSealed(t *testing.T, publish func(*os.File, string, any) error) {
	t.Helper()
	r.importBegin(t, "")
	r.started(t)
	injected := publish != nil
	if !injected {
		publish = publicationAdmissionWriteAt
	}
	if _, e := r.fleet.sealPublicationRestore(context.Background(), r.spec, publish); (e != nil) != injected {
		t.Fatal("seal", e)
	}
}

func (r *inventoryRestore) inspect() (RecoveryGraph, error) {
	return InspectRecoveryInventory(context.Background(), r.q)
}

func wantRestoreRefusal(t *testing.T, e error, reason, path string) {
	t.Helper()
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || refusal.Reason != reason || (path != "" && refusal.Path != path) {
		t.Fatalf("got %v, want %s at %s", e, reason, path)
	}
}

func restoreNodes(g RecoveryGraph, owner string) map[string]RecoveryGraphNode {
	out := map[string]RecoveryGraphNode{}
	for _, n := range g.Nodes {
		if _, _, ok := restoreOwnerRecord(n.Path); ok {
			out[n.Path] = n
		} else if _, ok := restoreReferenceOwner(n.Path); ok {
			out[n.Path] = n
		}
	}
	return out
}

func TestRebootInventoryRestoreAcceptsSnapshotRestore(t *testing.T) {
	r := newInventoryRestore(t)
	r.started(t)
	r.snapshotRestore(t, "prepared")
	// The pair the restore leaves is exactly the manifest's (the
	// RestoreSnapshot pre-start check).
	if e := verifyRestoredPair(context.Background(), r.mp, r.record); e != nil {
		t.Fatal("restored pair", e)
	}
	g, e := r.inspect()
	if e != nil {
		t.Fatal(e)
	}
	nodes := restoreNodes(g, r.owner)
	ref := snapshotRestoreDirectory + "/" + r.owner + ".json"
	want := map[string]string{r.base + restoreMarkerName: "intent", r.base + restorePreparedMarkerName: "result", ref: "intent"}
	if len(nodes) != len(want) {
		t.Fatal("restore nodes", nodes)
	}
	for p, kind := range want {
		if n := nodes[p]; n.Kind != kind || n.OwnerOperationID != r.owner {
			t.Fatal("restore node", p, n)
		}
	}
	b := nodes[r.base+restoreMarkerName].Restore
	if b == nil || *b != (RecoveryRestoreBinding{OperationID: r.owner, CommandSHA256: r.record.Spec.CommandSHA256, SnapshotID: r.record.Spec.SnapshotID, ManifestSHA256: r.record.Spec.ManifestSHA256, SpecSHA256: r.record.Spec.SHA256()}) {
		t.Fatal("binding", b)
	}
	if bindings := RebootRestoreBindings(g); len(bindings) != 1 || bindings[r.owner] != *b {
		t.Fatal("bindings", bindings)
	}
	raw, e := json.Marshal(g)
	if e != nil {
		t.Fatal(e)
	}
	if back, e := DecodeRecoveryGraph(bytes.NewReader(raw)); e != nil || back.SHA256() != g.SHA256() {
		t.Fatal("canonical graph", e)
	}
	// A storage collection of the owner selects only fleet/<owner>/, so the
	// root reference keeps it held.
	if RebootCollectionOwnerSubgraphSHA256(g, r.q.Owners[0].ProjectID, r.q.Owners[0].MachineID) != "" {
		t.Fatal("restored owner collectable with its root reference")
	}
}

func TestRebootInventoryRestoreAcceptsPublicationImport(t *testing.T) {
	r := newInventoryRestore(t)
	r.importSealed(t, nil)
	g, e := r.inspect()
	if e != nil {
		t.Fatal(e)
	}
	nodes := restoreNodes(g, r.owner)
	alloc := r.base + importAllocationFamily + "/"
	want := map[string]string{r.base + restoreMarkerName: "intent", r.base + restorePreparedMarkerName: "result", r.base + importMarkerName: "intent", r.base + importPreparedMarkerName: "result", r.base + importDisksMarkerName: "ownership", alloc + "01.intent.json": "ownership", alloc + "01.complete.json": "ownership"}
	if len(nodes) != len(want) {
		t.Fatal("import nodes", nodes)
	}
	for p, kind := range want {
		if n := nodes[p]; n.Kind != kind || n.OwnerOperationID != r.owner {
			t.Fatal("import node", p, n)
		}
	}
	b := nodes[r.base+restoreMarkerName].Restore
	if b == nil || !b.Import() || b.PublicationID != r.spec.Source.PublicationID || b.ImportSpecSHA256 != r.spec.SHA256() || b.SpecSHA256 != r.spec.Restore.SHA256() {
		t.Fatal("import binding", b)
	}
	// Without its redundant prepared marker (a crash after
	// restore-prepared.json), the import is still the writer's closed form:
	// StartPublicationRestore starts from restore-prepared.json alone.
	r = newInventoryRestore(t)
	r.importSealed(t, func(dir *os.File, name string, v any) error {
		if name == importPreparedMarkerName {
			return errors.New("crash before the import receipt")
		}
		return publicationAdmissionWriteAt(dir, name, v)
	})
	if _, e := os.Stat(filepath.Join(r.mp.Workspace, importPreparedMarkerName)); !os.IsNotExist(e) {
		t.Fatal("import receipt written", e)
	}
	if g, e = r.inspect(); e != nil {
		t.Fatal("import without its redundant receipt", e)
	}
	if _, ok := restoreNodes(g, r.owner)[r.base+importPreparedMarkerName]; ok {
		t.Fatal("phantom receipt")
	}
}

func TestRebootInventoryRestoreRefusesUnfinishedSnapshotRestore(t *testing.T) {
	for name, c := range map[string]struct {
		stop, path string
		runtime    bool
	}{
		"route only":            {"route", "fleet/" + strings.Repeat("a", 32) + ".json", false},
		"reference only":        {"reference", "fleet/" + strings.Repeat("a", 32) + ".json", false},
		"restore before clone":  {"restore", "fleet/" + strings.Repeat("a", 32) + "/" + restoreMarkerName, false},
		"prepared, not started": {"prepared", "fleet/" + strings.Repeat("a", 32) + "/" + restorePreparedMarkerName, false},
		"restore, started":      {"restore", "fleet/" + strings.Repeat("a", 32) + "/" + restoreMarkerName, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newInventoryRestore(t)
			if c.runtime {
				r.started(t)
			}
			r.snapshotRestore(t, c.stop)
			_, e := r.inspect()
			wantRestoreRefusal(t, e, RecoveryRefusalUnfinishedRestore, c.path)
		})
	}
	// An exclusive write that failed left restore.json empty.
	r := newInventoryRestore(t)
	r.snapshotRestore(t, "reference")
	if e := os.WriteFile(filepath.Join(r.mp.Workspace, restoreMarkerName), nil, 0600); e != nil {
		t.Fatal(e)
	}
	_, e := r.inspect()
	wantRestoreRefusal(t, e, RecoveryRefusalUnfinishedRestore, r.base+restoreMarkerName)
}

func TestRebootInventoryRestoreRefusesUnfinishedImport(t *testing.T) {
	owner := strings.Repeat("a", 32)
	base := "fleet/" + owner + "/"
	for _, boundary := range []string{"import-norestore", "restore-noallocation"} {
		t.Run(boundary, func(t *testing.T) {
			r := newInventoryRestore(t)
			r.importBegin(t, boundary)
			path := base + restoreMarkerName
			if boundary == "import-norestore" {
				path = "fleet/" + owner + ".json"
			}
			_, e := r.inspect()
			wantRestoreRefusal(t, e, RecoveryRefusalUnfinishedRestore, path)
		})
	}
	for _, point := range []string{"attempt-durable", "root-linked", "ownership-durable"} {
		t.Run(point, func(t *testing.T) {
			r := newInventoryRestore(t)
			r.importBegin(t, "restore-noallocation")
			e := allocatePublicationPairWithHook(context.Background(), r.mp, r.spec, func(p string) error {
				if p == point {
					return errors.New("crash at " + p)
				}
				return nil
			})
			if e == nil {
				t.Fatal("allocation did not stop")
			}
			_, e = r.inspect()
			wantRestoreRefusal(t, e, RecoveryRefusalUnfinishedRestore, base+importAllocationFamily+"/01.intent.json")
		})
	}
	// Allocated, not sealed: no restore-prepared.json.
	r := newInventoryRestore(t)
	r.importBegin(t, "")
	r.started(t)
	_, e := r.inspect()
	wantRestoreRefusal(t, e, RecoveryRefusalUnfinishedRestore, base+restoreMarkerName)
	// Sealed, never started: no prepared runtime.
	r = newInventoryRestore(t)
	r.importBegin(t, "")
	if e := os.WriteFile(filepath.Join(r.mp.Workspace, "persistent-disks", owner, "jails/firecracker", owner, "root", "root.ext4"), inventoryRestoreDisk, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(r.mp.Workspace, "persistent-disks", owner, "jails/firecracker", owner, "root", "data.ext4"), inventoryRestoreDisk, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := r.fleet.SealPublicationRestore(context.Background(), r.spec); e != nil {
		t.Fatal("seal", e)
	}
	_, e = r.inspect()
	wantRestoreRefusal(t, e, RecoveryRefusalUnfinishedRestore, base+restorePreparedMarkerName)
}

// restoreRewrite replaces a record with value's encoding, keeping its mode.
func restoreRewrite(t *testing.T, root, name string, value any) {
	t.Helper()
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, name), raw, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestRebootInventoryRestoreRefusesForeignSnapshotRecords(t *testing.T) {
	owner := strings.Repeat("a", 32)
	base := "fleet/" + owner + "/"
	ref := snapshotRestoreDirectory + "/" + owner + ".json"
	for name, c := range map[string]struct {
		change func(*testing.T, *inventoryRestore)
		reason string
		path   string
	}{
		"prepared differs": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Spec.Identity.Nonce = strings.Repeat("2", 64)
			restoreRewrite(t, r.root, base+restorePreparedMarkerName, other)
		}, RecoveryRefusalRestoreRecord, base + restorePreparedMarkerName},
		"reference differs": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Spec.Identity.Nonce = strings.Repeat("2", 64)
			restoreRewrite(t, r.root, ref, other)
		}, RecoveryRefusalRestoreRecord, ref},
		"reference missing": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Remove(filepath.Join(r.root, ref)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, ref},
		"restore of another command": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Spec.CommandSHA256 = strings.Repeat("c", 64)
			for _, n := range []string{base + restoreMarkerName, base + restorePreparedMarkerName, ref} {
				restoreRewrite(t, r.root, n, other)
			}
		}, RecoveryRefusalRestoreRecord, base + restoreMarkerName},
		"restore of another manifest": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Manifest.Command.KernelSHA256 = strings.Repeat("c", 64)
			other.Spec.ManifestSHA256 = other.Manifest.SHA256()
			for _, n := range []string{base + restoreMarkerName, base + restorePreparedMarkerName, ref} {
				restoreRewrite(t, r.root, n, other)
			}
		}, RecoveryRefusalRestoreRecord, base + restoreMarkerName},
		"unpinned kernel": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Manifest.Command.KernelSHA256 = strings.Repeat("c", 64)
			other.Spec.ManifestSHA256 = other.Manifest.SHA256()
			for _, n := range []string{base + restoreMarkerName, base + restorePreparedMarkerName, ref} {
				restoreRewrite(t, r.root, n, other)
			}
			v := r.routeEntry()
			v.RestoreManifestSHA256 = other.Spec.ManifestSHA256
			inventoryJSON(t, r.root, "fleet/"+owner+".json", v)
		}, RecoveryRefusalRestoreRecord, base + restoreMarkerName},
		"alternate encoding": {func(t *testing.T, r *inventoryRestore) {
			raw, _ := json.MarshalIndent(r.record, "", " ")
			if e := os.WriteFile(filepath.Join(r.root, base+restorePreparedMarkerName), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, base + restorePreparedMarkerName},
		"record mode": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Chmod(filepath.Join(r.root, base+restoreMarkerName), 0640); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, base + restoreMarkerName},
		"disk sizes": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Manifest.Data.Bytes++
			other.Spec.ManifestSHA256 = other.Manifest.SHA256()
			for _, n := range []string{base + restoreMarkerName, base + restorePreparedMarkerName, ref} {
				restoreRewrite(t, r.root, n, other)
			}
			v := r.routeEntry()
			v.RestoreManifestSHA256 = other.Spec.ManifestSHA256
			inventoryJSON(t, r.root, "fleet/"+owner+".json", v)
		}, RecoveryRefusalRestoreRecord, base + restorePreparedMarkerName},
		"ordinary route": {func(t *testing.T, r *inventoryRestore) {
			v := r.routeEntry()
			v.RestoreManifestSHA256 = ""
			inventoryJSON(t, r.root, "fleet/"+owner+".json", v)
		}, RecoveryRefusalRestoreRecord, base + restorePreparedMarkerName},
		"import record beside a snapshot restore": {func(t *testing.T, r *inventoryRestore) {
			restoreRewrite(t, r.root, base+importDisksMarkerName, publicationPairOwnership{})
		}, RecoveryRefusalRestoreRecord, base + restoreMarkerName},
		"stray reference name": {func(t *testing.T, r *inventoryRestore) {
			restoreRewrite(t, r.root, snapshotRestoreDirectory+"/x.json", r.record)
		}, RecoveryRefusalRestoreRecord, snapshotRestoreDirectory + "/x.json"},
		"reference directory mode": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Chmod(filepath.Join(r.root, snapshotRestoreDirectory), 0750); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, snapshotRestoreDirectory},
		"unbound reference": {func(t *testing.T, r *inventoryRestore) {
			other := r.record
			other.Spec.OperationID = strings.Repeat("9", 32)
			restoreRewrite(t, r.root, snapshotRestoreDirectory+"/"+strings.Repeat("9", 32)+".json", other)
		}, RecoveryRefusalSnapshotPublicationHistory, snapshotRestoreDirectory + "/" + strings.Repeat("9", 32) + ".json"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newInventoryRestore(t)
			r.started(t)
			r.snapshotRestore(t, "prepared")
			c.change(t, r)
			_, e := r.inspect()
			wantRestoreRefusal(t, e, c.reason, c.path)
		})
	}
}

func (r *inventoryRestore) routeEntry() fleetEntry {
	shape := r.q.FleetProfile.RuntimeProfile
	return fleetEntry{RuntimeProfile: shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Owner: r.owner, OperationID: r.owner, CommandSHA256: r.record.Spec.CommandSHA256, ProfileSHA256: profileHash(r.q.FleetProfile), NetworkMode: "isolated_no_nic", RuntimeUID: 65536, RuntimeGID: 65536, RestoreManifestSHA256: r.record.Spec.ManifestSHA256}
}

func TestRebootInventoryRestoreRefusesForeignImportRecords(t *testing.T) {
	owner := strings.Repeat("a", 32)
	base := "fleet/" + owner + "/"
	alloc := base + importAllocationFamily + "/"
	ref := snapshotRestoreDirectory + "/" + owner + ".json"
	read := func(t *testing.T, r *inventoryRestore, name string, v any) {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(r.root, name))
		if e != nil || json.Unmarshal(raw, v) != nil {
			t.Fatal(name, e)
		}
	}
	// foreignPair rewrites the complete attempt and its seals with one
	// change to the pair. foreign is an inode that names neither disk.
	foreignPair := func(t *testing.T, r *inventoryRestore, change func(*publicationPairOwnership, uint64)) {
		t.Helper()
		var pair publicationPairOwnership
		read(t, r, base+importDisksMarkerName, &pair)
		foreign := max(pair.Root.Inode, pair.Data.Inode) + 1
		for _, n := range []string{alloc + "01.intent.json", alloc + "01.complete.json"} {
			var a publicationAllocation
			read(t, r, n, &a)
			if a.Pair != pair {
				t.Fatal(n, "names another pair than the seals")
			}
			change(&a.Pair, foreign)
			restoreRewrite(t, r.root, n, a)
		}
		change(&pair, foreign)
		restoreRewrite(t, r.root, base+importDisksMarkerName, pair)
	}
	for name, c := range map[string]struct {
		change func(*testing.T, *inventoryRestore)
		reason string
		path   string
	}{
		"import of another spec": {func(t *testing.T, r *inventoryRestore) {
			var st PublicationImportStatus
			read(t, r, base+importMarkerName, &st)
			st.Spec.Source.BackendID = "other-lab"
			restoreRewrite(t, r.root, base+importMarkerName, st)
		}, RecoveryRefusalRestoreRecord, base + importPreparedMarkerName},
		"import marker prepared": {func(t *testing.T, r *inventoryRestore) {
			var st PublicationImportStatus
			read(t, r, base+importMarkerName, &st)
			st.State = "prepared"
			restoreRewrite(t, r.root, base+importMarkerName, st)
		}, RecoveryRefusalRestoreRecord, base + importMarkerName},
		"import receipt differs": {func(t *testing.T, r *inventoryRestore) {
			var st PublicationImportStatus
			read(t, r, base+importPreparedMarkerName, &st)
			st.State = "receiving"
			restoreRewrite(t, r.root, base+importPreparedMarkerName, st)
		}, RecoveryRefusalRestoreRecord, base + importPreparedMarkerName},
		"import marker missing": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Remove(filepath.Join(r.root, base+importMarkerName)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, base + restoreMarkerName},
		"reference beside an import": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Mkdir(filepath.Join(r.root, snapshotRestoreDirectory), 0700); e != nil {
				t.Fatal(e)
			}
			restoreRewrite(t, r.root, ref, r.record)
		}, RecoveryRefusalRestoreRecord, ref},
		"seals differ": {func(t *testing.T, r *inventoryRestore) {
			var pair publicationPairOwnership
			read(t, r, base+importDisksMarkerName, &pair)
			pair.Root.Inode++
			restoreRewrite(t, r.root, base+importDisksMarkerName, pair)
		}, RecoveryRefusalRestoreRecord, base + importDisksMarkerName},
		"seals missing": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Remove(filepath.Join(r.root, base+importDisksMarkerName)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, base + importDisksMarkerName},
		"complete differs": {func(t *testing.T, r *inventoryRestore) {
			var a publicationAllocation
			read(t, r, alloc+"01.complete.json", &a)
			a.DirectoryInode++
			restoreRewrite(t, r.root, alloc+"01.complete.json", a)
		}, RecoveryRefusalRestoreRecord, alloc + "01.intent.json"},
		"attempt of another owner identity": {func(t *testing.T, r *inventoryRestore) {
			for _, n := range []string{"01.intent.json", "01.complete.json"} {
				var a publicationAllocation
				read(t, r, alloc+n, &a)
				a.UID++
				restoreRewrite(t, r.root, alloc+n, a)
			}
		}, RecoveryRefusalRestoreRecord, alloc + "01.complete.json"},
		"attempt gap": {func(t *testing.T, r *inventoryRestore) {
			var a publicationAllocation
			read(t, r, alloc+"01.intent.json", &a)
			a.Attempt = 3
			restoreRewrite(t, r.root, alloc+"03.intent.json", a)
		}, RecoveryRefusalRestoreRecord, alloc + "01.intent.json"},
		"unretired earlier attempt": {func(t *testing.T, r *inventoryRestore) {
			var a publicationAllocation
			read(t, r, alloc+"01.intent.json", &a)
			a.Attempt = 2
			for _, n := range []string{"02.intent.json", "02.complete.json"} {
				restoreRewrite(t, r.root, alloc+n, a)
			}
		}, RecoveryRefusalRestoreRecord, alloc + "01.intent.json"},
		"retired and complete": {func(t *testing.T, r *inventoryRestore) {
			var a publicationAllocation
			read(t, r, alloc+"01.intent.json", &a)
			restoreRewrite(t, r.root, alloc+"01.retired.json", a)
		}, RecoveryRefusalRestoreRecord, alloc + "01.intent.json"},
		"unknown journal name": {func(t *testing.T, r *inventoryRestore) {
			restoreRewrite(t, r.root, alloc+"01.other.json", struct{}{})
		}, RecoveryRefusalRestoreRecord, alloc + "01.other.json"},
		"journal subdirectory": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Mkdir(filepath.Join(r.root, alloc+"x"), 0700); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, alloc + "x"},
		"journal mode": {func(t *testing.T, r *inventoryRestore) {
			if e := os.Chmod(filepath.Join(r.root, base+importAllocationFamily), 0750); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreRecord, base + importAllocationFamily},
		// The prepared record's own disks are bound to the files by the
		// prepared-provenance reader, so the foreign pair is the journal's:
		// a complete attempt and its seals naming another root disk.
		//
		// The foreign inode names neither disk. An increment alone is not
		// enough: the allocator links the root disk and then the data disk,
		// and tmpfs often gives them consecutive inodes, so root+1 can be the
		// data disk's own inode. The journal then names one inode for both
		// disks, and the allocation record check refuses it first, at
		// 01.complete.json ("a pair on one inode" below pins that case).
		"prepared disks of another pair": {func(t *testing.T, r *inventoryRestore) {
			foreignPair(t, r, func(p *publicationPairOwnership, foreign uint64) { p.Root.Inode = foreign })
		}, RecoveryRefusalRestoreRecord, base + importDisksMarkerName},
		"prepared data disk of another pair": {func(t *testing.T, r *inventoryRestore) {
			foreignPair(t, r, func(p *publicationPairOwnership, foreign uint64) { p.Data.Inode = foreign })
		}, RecoveryRefusalRestoreRecord, base + importDisksMarkerName},
		"a pair on one inode": {func(t *testing.T, r *inventoryRestore) {
			foreignPair(t, r, func(p *publicationPairOwnership, _ uint64) { p.Root.Inode = p.Data.Inode })
		}, RecoveryRefusalRestoreRecord, alloc + "01.complete.json"},
		"prepared in another jail": {func(t *testing.T, r *inventoryRestore) {
			var p PersistentOwnership
			read(t, r, base+"persistent-ownership/"+owner+".prepared.json", &p)
			p.Jail.Inode++
			restoreRewrite(t, r.root, base+"persistent-ownership/"+owner+".prepared.json", p)
		}, RecoveryRefusalRestoreRecord, base + importDisksMarkerName},
		"journal without its seals record (pre-journal import)": {func(t *testing.T, r *inventoryRestore) {
			if e := os.RemoveAll(filepath.Join(r.root, base+importAllocationFamily)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalSnapshotPublicationHistory, base + importDisksMarkerName},
	} {
		t.Run(name, func(t *testing.T) {
			r := newInventoryRestore(t)
			r.importSealed(t, nil)
			c.change(t, r)
			_, e := r.inspect()
			wantRestoreRefusal(t, e, c.reason, c.path)
		})
	}
}

// A retried allocation: the first attempt retired (its disks removed before
// its record), the second complete. Only the complete attempt binds disks.
func TestRebootInventoryRestoreAcceptsRetriedAllocation(t *testing.T) {
	r := newInventoryRestore(t)
	r.importBegin(t, "restore-noallocation")
	if e := allocatePublicationPairWithHook(context.Background(), r.mp, r.spec, func(p string) error {
		if p == "root-linked" {
			return errors.New("crash after the root link")
		}
		return nil
	}); e == nil {
		t.Fatal("allocation did not stop")
	}
	// Begin's replay retires the partial attempt and allocates anew.
	r.importBegin(t, "")
	r.started(t)
	if _, e := r.fleet.SealPublicationRestore(context.Background(), r.spec); e != nil {
		t.Fatal("seal", e)
	}
	g, e := r.inspect()
	if e != nil {
		t.Fatal(e)
	}
	alloc := r.base + importAllocationFamily + "/"
	nodes := restoreNodes(g, r.owner)
	for _, n := range []string{"01.intent.json", "01.retired.json", "02.intent.json", "02.complete.json"} {
		if nodes[alloc+n].Kind != "ownership" {
			t.Fatal("journal record", n, nodes)
		}
	}
}

// The graph rule (restoreNodeValid, restoreSetsValid) on the accepted
// graphs: each change a control plane must not accept is invalid.
func TestRebootRestoreGraphRule(t *testing.T) {
	owner := strings.Repeat("a", 32)
	base := "fleet/" + owner + "/"
	ref := snapshotRestoreDirectory + "/" + owner + ".json"
	edit := func(g RecoveryGraph, change func(*RecoveryGraph)) RecoveryGraph {
		out := g
		out.Nodes = make([]RecoveryGraphNode, len(g.Nodes))
		for i, n := range g.Nodes {
			if n.Restore != nil {
				b := *n.Restore
				n.Restore = &b
			}
			out.Nodes[i] = n
		}
		out.Edges = append([]RecoveryGraphEdge{}, g.Edges...)
		change(&out)
		return out
	}
	node := func(g *RecoveryGraph, p string) *RecoveryGraphNode {
		for i := range g.Nodes {
			if g.Nodes[i].Path == p {
				return &g.Nodes[i]
			}
		}
		t.Fatal("no node", p)
		return nil
	}
	drop := func(g *RecoveryGraph, p string) {
		var nodes []RecoveryGraphNode
		for _, n := range g.Nodes {
			if n.Path != p {
				nodes = append(nodes, n)
			}
		}
		var edges []RecoveryGraphEdge
		for _, e := range g.Edges {
			if e.From != p && e.To != p {
				edges = append(edges, e)
			}
		}
		g.Nodes, g.Edges = nodes, edges
	}
	r := newInventoryRestore(t)
	r.started(t)
	r.snapshotRestore(t, "prepared")
	restored, e := r.inspect()
	if e != nil {
		t.Fatal(e)
	}
	i := newInventoryRestore(t)
	i.importSealed(t, nil)
	imported, e := i.inspect()
	if e != nil {
		t.Fatal(e)
	}
	for name, c := range map[string]struct {
		g      RecoveryGraph
		change func(*RecoveryGraph)
	}{
		"binding dropped": {restored, func(g *RecoveryGraph) { node(g, base+restoreMarkerName).Restore = nil }},
		"binding on prepared": {restored, func(g *RecoveryGraph) {
			node(g, base+restorePreparedMarkerName).Restore = node(g, base+restoreMarkerName).Restore
		}},
		"binding of another owner": {restored, func(g *RecoveryGraph) { node(g, base+restoreMarkerName).Restore.OperationID = strings.Repeat("9", 32) }},
		"binding of another manifest": {restored, func(g *RecoveryGraph) {
			node(g, base+restoreMarkerName).Restore.ManifestSHA256 = strings.Repeat("c", 64)
		}},
		"binding of another command": {restored, func(g *RecoveryGraph) {
			node(g, base+restoreMarkerName).Restore.CommandSHA256 = strings.Repeat("c", 64)
		}},
		"binding names an import": {restored, func(g *RecoveryGraph) {
			b := node(g, base+restoreMarkerName).Restore
			b.PublicationID, b.ImportSpecSHA256 = strings.Repeat("2", 32), strings.Repeat("c", 64)
		}},
		"reference dropped":         {restored, func(g *RecoveryGraph) { drop(g, ref) }},
		"prepared dropped":          {restored, func(g *RecoveryGraph) { drop(g, base+restorePreparedMarkerName) }},
		"reference of another kind": {restored, func(g *RecoveryGraph) { node(g, ref).Kind = "result" }},
		"prepared of another kind":  {restored, func(g *RecoveryGraph) { node(g, base+restorePreparedMarkerName).Kind = "intent" }},
		"import binding dropped": {imported, func(g *RecoveryGraph) {
			b := node(g, base+restoreMarkerName).Restore
			b.PublicationID, b.ImportSpecSHA256 = "", ""
		}},
		"import seals dropped":  {imported, func(g *RecoveryGraph) { drop(g, base+importDisksMarkerName) }},
		"import marker dropped": {imported, func(g *RecoveryGraph) { drop(g, base+importMarkerName) }},
		"import journal dropped": {imported, func(g *RecoveryGraph) {
			drop(g, base+importAllocationFamily+"/01.intent.json")
			drop(g, base+importAllocationFamily+"/01.complete.json")
		}},
		"import publication only": {imported, func(g *RecoveryGraph) { node(g, base+restoreMarkerName).Restore.ImportSpecSHA256 = "" }},
	} {
		if bad := edit(c.g, c.change); bad.Valid() {
			t.Error(name, "accepted")
		}
	}
	if !edit(restored, func(*RecoveryGraph) {}).Valid() || !edit(imported, func(*RecoveryGraph) {}).Valid() {
		t.Fatal("unchanged graphs")
	}
	// A graph without a restored owner carries no restore key at all.
	plain := newInventoryRestore(t)
	plain.add(owner, owner, 65536)
	g, e := plain.inspect()
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(g)
	if bytes.Contains(raw, []byte(`"restore"`)) {
		t.Fatal("restore key in an ordinary graph")
	}
}
