//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"golang.org/x/sys/unix"
)

type deletedPairFixture struct {
	root, prefix, owner, route, stop, prepared string
	record                                     snapshotRecord
	deletion                                   SnapshotCommand
	seal                                       snapshotPairSeal
}

func deletedPairCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func deletedPairWrite(t *testing.T, name string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	deletedPairCheck(t, err)
	deletedPairCheck(t, os.MkdirAll(filepath.Dir(name), 0700))
	deletedPairCheck(t, os.WriteFile(name, b, 0600))
}

// Use the capture writer and real delete operation, with the same byte-copy
// seam as the inventory tests on filesystems without reflink.
func newDeletedPairFixture(t *testing.T) deletedPairFixture {
	t.Helper()
	root := snapshotProtectedTemp(t)
	dir := filepath.Join(root, snapshotArtifactDirectory)
	id := strings.Repeat("3", 32)
	p := Profile{Workspace: filepath.Join(root, "fleet", id), UID: 65536, GID: 65536}
	r := snapshotTestRecord()
	r.Command.SourceStartOperationID, r.Command.DiskOwnerOperationID = id, id
	r.Command.SourceNodeID = "lab"
	r.Command.ProjectID, r.Command.SourceMachineID = strings.Repeat("b", 32), strings.Repeat("1", 32)
	deletedPairCheck(t, os.MkdirAll(p.Workspace, 0700))
	jail, err := makeRestartJail(p, id)
	deletedPairCheck(t, err)
	defer unix.Close(jail)
	const size = 32768
	for i, name := range []string{"root.ext4", "data.ext4"} {
		fd, err := unix.Openat(jail, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0600)
		deletedPairCheck(t, err)
		f := os.NewFile(uintptr(fd), name)
		_, err = f.Write([]byte{byte(i)})
		deletedPairCheck(t, err)
		deletedPairCheck(t, f.Truncate(size))
		deletedPairCheck(t, f.Chown(int(p.UID), int(p.GID)))
		deletedPairCheck(t, f.Close())
	}
	r.Root, r.Data, err = sealRetainedPair(t.Context(), p, id)
	deletedPairCheck(t, err)
	st := stoppedObservation(observationFixture())
	st.OperationID = id
	shutdown := shutdownTestEvidence(st)
	fs := FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat("a", 32), FilesystemBytes: size, BlockSize: 4096, SuperblockSHA256: strings.Repeat("b", 64), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
	shutdown.RootFilesystem, shutdown.DataFilesystem = &fs, &fs
	st.Shutdown = &shutdown
	r.Command.StopOperationID, r.Command.ShutdownEvidenceSHA256 = shutdown.StopOperationID, ShutdownEvidenceSHA256(shutdown)
	r.Command.OperationID = strings.Repeat("6", 32)
	r.Command.IssuedAt = st.StoppedAt.Add(time.Minute)
	r.Manifest.Command = r.Command
	r.Manifest.CreatedAt = r.Command.IssuedAt.Add(time.Minute)
	r.Manifest.Root = SnapshotDisk{r.Root.Bytes, r.Root.SHA256}
	r.Manifest.Data = SnapshotDisk{r.Data.Bytes, r.Data.SHA256}
	_, owned := ownershipFixture(t)
	owned.OperationID = id
	owned.RuntimeProfileSHA256 = p.RuntimeShape().SHA256()
	owned.RootSize, owned.DataSize = size, size
	owned.RootDisk = ObjectIdentity{r.Root.Device, r.Root.Inode}
	owned.DataDisk = ObjectIdentity{r.Data.Device, r.Data.Inode}
	owned.PreparedAtUTC = st.StartedAt
	owned.RuntimeUID, owned.RuntimeGID = p.UID, p.GID
	st.Evidence.RuntimeUID = p.UID
	route := fleetEntry{Version: 1, Owner: id, OperationID: id, CommandSHA256: st.CommandSHA256, NetworkMode: st.NetworkMode, RuntimeUID: p.UID, RuntimeGID: p.GID, ProfileSHA256: profileHash(p)}
	x := deletedPairFixture{root: root, prefix: filepath.Join(dir, r.Command.SnapshotID), owner: filepath.Join(root, "fleet", id), record: r}
	x.route = x.owner + ".json"
	x.stop = filepath.Join(x.owner, persistentJournalName, id+".stopped.json")
	x.prepared = filepath.Join(x.owner, "persistent-ownership", id+".prepared.json")
	deletedPairWrite(t, x.route, route)
	deletedPairWrite(t, x.stop, st)
	deletedPairCheck(t, writePersistentPrepared(x.owner, owned))
	held := inventoryNodeHeld{root: root, source: p}
	held.capture(t, r)
	x.deletion = r.Command
	x.deletion.Action = "delete"
	x.deletion.OperationID = strings.Repeat("7", 32)
	x.deletion.IssuedAt = r.Manifest.CreatedAt.Add(time.Minute)
	x.deletion.SnapshotManifestSHA256 = r.Manifest.SHA256()
	fleet := PersistentFleet{p: Profile{Workspace: root}}
	_, err = fleet.Snapshot(t.Context(), x.deletion)
	deletedPairCheck(t, err)
	b, err := os.ReadFile(x.prefix + "/seals.json")
	deletedPairCheck(t, err)
	deletedPairCheck(t, json.Unmarshal(b, &x.seal))
	deletedPairCheck(t, removePersistentOwned(p.Workspace, id))
	return x
}

func (x deletedPairFixture) verify(t *testing.T, pass bool) {
	t.Helper()
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	before := strictDamageTree(t, x.root)
	got, err := VerifyDeletedSnapshotHistoryAt(t.Context(), ws)
	if !slices.Equal(before, strictDamageTree(t, x.root)) {
		t.Fatal("snapshot verification modified workspace")
	}
	if !pass {
		if owners, ownerErr := VerifyDeletedSnapshotOwnersAt(t.Context(), ws); owners != nil || !errors.Is(ownerErr, ErrRecoveryRequired) {
			t.Fatalf("owners %v, err %v", owners, ownerErr)
		}
		if !errors.Is(err, ErrRecoveryRequired) || got != nil {
			t.Fatalf("got %d proof(s), err %v", len(got), err)
		}
		return
	}
	deletedPairCheck(t, err)
	m := x.record.Manifest
	if len(got) != 1 || got[0].Binding.State != RecoverySnapshotDeleted || got[0].Binding.SnapshotID != m.Command.SnapshotID ||
		got[0].Binding.ManifestSHA256 != m.SHA256() || got[0].Capture.SHA256() != m.Command.SHA256() ||
		got[0].Delete.SHA256() != x.deletion.SHA256() || got[0].Root != m.Root || got[0].Data != m.Data {
		t.Fatalf("incorrect evidence: %+v", got)
	}
}

func TestDeletedSnapshotEvidence(t *testing.T) {
	x := newDeletedPairFixture(t)
	x.verify(t, true)
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := VerifyDeletedSnapshotOwnersAt(ctx, ws); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled owners", err)
	}
	if got, err := VerifyDeletedSnapshotHistoryAt(ctx, ws); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("canceled", err)
	}
}

func TestDeletedSnapshotEvidenceRepeatedCapture(t *testing.T) {
	for _, change := range []string{"identical", "root", "data"} {
		t.Run(change, func(t *testing.T) {
			first := newDeletedPairFixture(t)
			first.verify(t, true)

			// Check the second history alone before combining the two.
			// Rebind every affected record so each pair is internally valid.
			dir := filepath.Dir(first.prefix)
			saved := filepath.Join(first.root, "first-capture")
			deletedPairCheck(t, os.Rename(dir, saved))
			second := first
			r := &second.record
			r.Command.SnapshotID = strings.Repeat("f", 32)
			r.Command.OperationID = strings.Repeat("8", 32)
			r.Command.IssuedAt = first.deletion.IssuedAt.Add(time.Minute)
			r.Manifest.Command = r.Command
			r.Manifest.CreatedAt = r.Command.IssuedAt.Add(time.Minute)
			switch change {
			case "root":
				r.Root.SHA256 = snapshotHash("different root")
			case "data":
				r.Data.SHA256 = snapshotHash("different data")
			}
			r.Manifest.Root.SHA256, r.Manifest.Data.SHA256 = r.Root.SHA256, r.Data.SHA256
			second.seal.Root.SHA256, second.seal.Data.SHA256 = r.Root.SHA256, r.Data.SHA256
			second.seal.ManifestSHA256 = r.Manifest.SHA256()
			second.deletion = r.Command
			second.deletion.Action = "delete"
			second.deletion.OperationID = strings.Repeat("9", 32)
			second.deletion.IssuedAt = r.Manifest.CreatedAt.Add(time.Minute)
			second.deletion.SnapshotManifestSHA256 = second.seal.ManifestSHA256
			second.prefix = filepath.Join(dir, r.Command.SnapshotID)
			deletedPairWrite(t, second.prefix+".intent.json", *r)
			deletedPairWrite(t, second.prefix+"/seals.json", second.seal)
			deletedPairWrite(t, second.prefix+".ready.json", *r)
			second.rewriteDelete(t)
			second.verify(t, true)

			entries, err := os.ReadDir(saved)
			deletedPairCheck(t, err)
			for _, entry := range entries {
				deletedPairCheck(t, os.Rename(filepath.Join(saved, entry.Name()), filepath.Join(dir, entry.Name())))
			}
			deletedPairCheck(t, os.Remove(saved))
			ws, err := os.Open(first.root)
			deletedPairCheck(t, err)
			defer ws.Close()
			before := strictDamageTree(t, first.root)
			history, historyErr := VerifyDeletedSnapshotHistoryAt(t.Context(), ws)
			if !slices.Equal(before, strictDamageTree(t, first.root)) {
				t.Fatal("history verification changed the workspace")
			}
			owners, ownerErr := VerifyDeletedSnapshotOwnersAt(t.Context(), ws)
			if !slices.Equal(before, strictDamageTree(t, first.root)) {
				t.Fatal("owner verification changed the workspace")
			}
			if change != "identical" {
				if history != nil || !errors.Is(historyErr, ErrRecoveryRequired) || owners != nil || !errors.Is(ownerErr, ErrRecoveryRequired) {
					t.Fatalf("conflicting captures returned %d records (%v), %d owners (%v)", len(history), historyErr, len(owners), ownerErr)
				}
				return
			}
			deletedPairCheck(t, historyErr)
			deletedPairCheck(t, ownerErr)
			c := first.record.Command
			want := RecoveryOwnerClaim{OwnerOperationID: c.DiskOwnerOperationID, ProjectID: c.ProjectID, MachineID: c.SourceMachineID}
			if len(history) != 2 || history[0].Binding.ManifestSHA256 != first.record.Manifest.SHA256() ||
				history[1].Binding.ManifestSHA256 != r.Manifest.SHA256() || len(owners) != 1 || owners[0] != want {
				t.Fatal("expected both captures and one owner")
			}
		})
	}
}

func TestDeletedSnapshotEvidenceRefuses(t *testing.T) {
	for _, suffix := range []string{".intent.json", ".ready.json", ".delete.json", ".deleted.json", "/seals.json"} {
		t.Run("missing"+suffix, func(t *testing.T) {
			x := newDeletedPairFixture(t)
			deletedPairCheck(t, os.Remove(x.prefix+suffix))
			x.verify(t, false)
		})
	}
	for name, mutate := range map[string]func(*testing.T, deletedPairFixture){
		"missing family": func(t *testing.T, x deletedPairFixture) { deletedPairCheck(t, os.RemoveAll(filepath.Dir(x.prefix))) },
		"empty family": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.RemoveAll(filepath.Dir(x.prefix)))
			deletedPairCheck(t, os.Mkdir(filepath.Dir(x.prefix), 0700))
		},
		"unfinished capture": func(t *testing.T, x deletedPairFixture) { deletedPairCheck(t, os.Truncate(x.prefix+".ready.json", 0)) },
		"delete before ready": func(t *testing.T, x deletedPairFixture) {
			when := time.Unix(1, 0)
			deletedPairCheck(t, os.Chtimes(x.prefix+".delete.json", when, when))
		},
		"premature command": func(t *testing.T, x deletedPairFixture) {
			x.deletion.IssuedAt = x.record.Command.IssuedAt
			x.rewriteDelete(t)
		},
		"delete reuses source start": func(t *testing.T, x deletedPairFixture) {
			x.deletion.OperationID = x.record.Command.SourceStartOperationID
			x.rewriteDelete(t)
		},
		"same operation": func(t *testing.T, x deletedPairFixture) {
			x.deletion.OperationID = x.record.Command.OperationID
			x.rewriteDelete(t)
		},
		"foreign delete": func(t *testing.T, x deletedPairFixture) {
			x.deletion.DiskOwnerOperationID = strings.Repeat("5", 32)
			x.rewriteDelete(t)
		},
		"foreign tombstone": func(t *testing.T, x deletedPairFixture) {
			x.deletion.SourceNodeID = "elsewhere"
			deletedPairWrite(t, x.prefix+".deleted.json", x.deletion)
		},
		"wrong manifest": func(t *testing.T, x deletedPairFixture) {
			x.deletion.SnapshotManifestSHA256 = strings.Repeat("e", 64)
			x.rewriteDelete(t)
		},
		"wrong seal": func(t *testing.T, x deletedPairFixture) {
			x.seal.Data.SHA256 = x.seal.Root.SHA256
			deletedPairWrite(t, x.prefix+"/seals.json", x.seal)
		},
		"alias seal": func(t *testing.T, x deletedPairFixture) {
			x.seal.Root.Inode = x.record.Root.Inode
			deletedPairWrite(t, x.prefix+"/seals.json", x.seal)
		},
		"clones on another device": func(t *testing.T, x deletedPairFixture) {
			path := x.prefix + "/seals.json"
			info, err := os.Stat(path)
			deletedPairCheck(t, err)
			x.seal.Root.Device++
			x.seal.Data.Device = x.seal.Root.Device
			deletedPairWrite(t, path, x.seal)
			// Preserve chronology so the device mismatch drives the refusal.
			deletedPairCheck(t, os.Chtimes(path, info.ModTime(), info.ModTime()))
		},
		"retired owner route": func(t *testing.T, x deletedPairFixture) {
			dir := x.owner + "/" + FleetRetiredRouteFamily
			deletedPairCheck(t, os.Mkdir(dir, 0700))
			deletedPairCheck(t, os.Rename(x.route, dir+"/"+filepath.Base(x.route)))
		},
		"moved ordinary stop": func(t *testing.T, x deletedPairFixture) {
			dir := x.owner + "/" + checkpointJournalName
			deletedPairCheck(t, os.Mkdir(dir, 0700))
			deletedPairCheck(t, os.Rename(x.stop, dir+"/"+x.record.Command.SourceStartOperationID+".checkpoint-stopped.json"))
		},
		"wrong route": func(t *testing.T, x deletedPairFixture) { deletedPairWrite(t, x.route, fleetEntry{}) },
		"wrong source disk": func(t *testing.T, x deletedPairFixture) {
			var p PersistentOwnership
			b, err := os.ReadFile(x.prepared)
			deletedPairCheck(t, err)
			deletedPairCheck(t, json.Unmarshal(b, &p))
			p.RootDisk, p.DataDisk = p.DataDisk, p.RootDisk
			deletedPairWrite(t, x.prepared, p)
		},
		"missing stop": func(t *testing.T, x deletedPairFixture) { deletedPairCheck(t, os.Remove(x.stop)) },
		"conflicting stops": func(t *testing.T, x deletedPairFixture) {
			deletedPairWrite(t, x.owner+"/"+checkpointJournalName+"/"+x.record.Command.SourceStartOperationID+".checkpoint-stopped.json", PersistentStatus{})
		},
		"leftover disk": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.WriteFile(x.prefix+"/data.ext4", nil, 0600))
		},
		"foreign object": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.WriteFile(x.prefix+".other", nil, 0600))
		},
		"symlink pair": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.Rename(x.prefix, x.root+"/other"))
			deletedPairCheck(t, os.Symlink(x.root+"/other", x.prefix))
		},
		"symlink references": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.Symlink(x.root, x.root+"/"+snapshotRestoreDirectory))
		},
		"hardlinked ready": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.Link(x.prefix+".ready.json", x.root+"/copy"))
		},
		"permissive": func(t *testing.T, x deletedPairFixture) { deletedPairCheck(t, os.Chmod(x.prefix+".ready.json", 0644)) },
		"foreign uid": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.Chown(x.prefix+"/seals.json", 61001, -1))
		},
		"fifo": func(t *testing.T, x deletedPairFixture) {
			n := x.prefix + ".intent.json"
			deletedPairCheck(t, os.Remove(n))
			deletedPairCheck(t, unix.Mkfifo(n, 0600))
		},
		"oversize": func(t *testing.T, x deletedPairFixture) {
			deletedPairCheck(t, os.Truncate(x.prefix+".deleted.json", 65537))
		},
	} {
		t.Run(name, func(t *testing.T) { x := newDeletedPairFixture(t); mutate(t, x); x.verify(t, false) })
	}
}

func (x deletedPairFixture) rewriteDelete(t *testing.T) {
	deletedPairWrite(t, x.prefix+".delete.json", x.deletion)
	deletedPairWrite(t, x.prefix+".deleted.json", x.deletion)
}

func TestDeletedSnapshotOwnerRequiresRestoreReference(t *testing.T) {
	x := newDeletedPairFixture(t)
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	raw, err := os.ReadFile(x.route)
	deletedPairCheck(t, err)
	var route fleetEntry
	deletedPairCheck(t, json.Unmarshal(raw, &route))
	route.RestoreManifestSHA256 = snapshotHash("missing parent")
	deletedPairWrite(t, x.route, route)
	x.verify(t, true)
	if got, err := VerifyDeletedSnapshotOwnersAt(t.Context(), ws); got != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("accepted restore-backed source without a reference", got, err)
	}
}

func TestDeletedSnapshotEvidenceReferences(t *testing.T) {
	x := newDeletedPairFixture(t)
	id := strings.Repeat("e", 32)
	ref := snapshotRestoreRecord{Manifest: x.record.Manifest, Spec: SnapshotRestoreSpec{SnapshotID: x.record.Command.SnapshotID, ManifestSHA256: x.record.Manifest.SHA256(), ProjectID: x.record.Command.ProjectID, OperationID: id, CommandSHA256: strings.Repeat("f", 64), NetworkMode: "isolated_no_nic", Identity: guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: x.record.Command.SnapshotID, MachineID: strings.Repeat("2", 32), OperationID: id, Nonce: strings.Repeat("1", 64)}}}
	owner := x.root + "/fleet/" + id
	deletedPairWrite(t, owner+".json", snapshotRestoreRoute(Profile{}, ref.Spec, 65537, 65537))
	deletedPairWrite(t, x.root+"/"+snapshotRestoreDirectory+"/"+id+".json", ref)
	deletedPairWrite(t, owner+"/"+restoreMarkerName, ref)
	x.verify(t, false)
	deletedPairWrite(t, owner+"/"+restorePreparedMarkerName, ref)
	x.verify(t, true)
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	verifyLocalOwners(t, ws, x.record.Command, RecoveryOwnerClaim{OwnerOperationID: id, MachineID: ref.Spec.Identity.MachineID, ProjectID: ref.Spec.ProjectID})
	c := (&inventoryNodeHeld{}).exportCommand(x.record, strings.Repeat("8", 32), strings.Repeat("9", 32))
	export := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
	deletedPairCheck(t, writeExport(x.root, export))
	x.verify(t, false)
	export.Decision = &ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	for _, state := range []string{"closing", "released"} {
		export.State = state
		deletedPairCheck(t, writeExport(x.root, export))
	}
	x.verify(t, true)
	// A self-consistent set of markers can still claim the source machine twice.
	ref.Spec.Identity.MachineID = x.record.Command.SourceMachineID
	deletedPairWrite(t, owner+".json", snapshotRestoreRoute(Profile{}, ref.Spec, 65537, 65537))
	deletedPairWrite(t, x.root+"/"+snapshotRestoreDirectory+"/"+id+".json", ref)
	deletedPairWrite(t, owner+"/"+restoreMarkerName, ref)
	deletedPairWrite(t, owner+"/"+restorePreparedMarkerName, ref)
	x.verify(t, true)
	if got, err := VerifyDeletedSnapshotOwnersAt(t.Context(), ws); got != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("accepted conflicting fork", got, err)
	}
}

func verifyLocalOwners(t *testing.T, ws *os.File, source SnapshotCommand, second RecoveryOwnerClaim) {
	t.Helper()
	before := strictDamageTree(t, ws.Name())
	got, err := VerifyDeletedSnapshotOwnersAt(t.Context(), ws)
	deletedPairCheck(t, err)
	want := []RecoveryOwnerClaim{{OwnerOperationID: source.DiskOwnerOperationID, ProjectID: source.ProjectID, MachineID: source.SourceMachineID}, second}
	if !slices.Equal(got, want) || !slices.Equal(before, strictDamageTree(t, ws.Name())) {
		t.Fatalf("owners %v, want %v or tree changed", got, want)
	}
	_, err = ws.Stat()
	deletedPairCheck(t, err)
}

// A second pair came from a direct warm resume. Its source operation is
// distinct from the owner, and only the checkpoint journal holds its stop.
func TestDeletedSnapshotEvidenceMixedSources(t *testing.T) {
	x := newDeletedPairFixture(t)
	// The copy seam must preserve the same-device invariant of a real
	// reflink. The checkpoint scratch mount may differ from the snapshot
	// mount, so create the warm source alongside the snapshot workspace.
	t.Setenv("SHAPEBOX_CHECKPOINT_TEST_PARENT", filepath.Dir(x.root))
	m, c, owned := snapshotResumeFixture(t)
	lock, err := m.snapshotLock()
	deletedPairCheck(t, err)
	defer lock.Close()
	st, err := m.snapshotStopped(t.Context(), lock, c)
	deletedPairCheck(t, err)
	root, data, err := snapshotSourceSeals(t.Context(), m.p, st)
	deletedPairCheck(t, err)
	c.OperationID, c.SnapshotID = strings.Repeat("4", 32), strings.Repeat("2", 32)
	c.IssuedAt = st.StoppedAt.Add(time.Minute)
	r := snapshotRecord{Command: c, Root: root, Data: data, Manifest: SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: SnapshotDisk{root.Bytes, root.SHA256}, Data: SnapshotDisk{data.Bytes, data.SHA256}, CreatedAt: c.IssuedAt.Add(time.Minute)}}
	owner := x.root + "/fleet/" + c.DiskOwnerOperationID
	route := fleetEntry{Version: 1, Owner: c.DiskOwnerOperationID, OperationID: st.OperationID, CommandSHA256: st.CommandSHA256, NetworkMode: st.NetworkMode, RuntimeUID: owned.RuntimeUID, RuntimeGID: owned.RuntimeGID, ProfileSHA256: profileHash(m.p), RuntimeProfile: c.RuntimeProfile, RuntimeProfileSHA256: c.RuntimeProfileSHA256}
	original := route
	original.OperationID, original.CommandSHA256 = c.DiskOwnerOperationID, c.KernelSHA256
	deletedPairWrite(t, owner+".json", original)
	deletedPairWrite(t, x.root+"/fleet/"+st.OperationID+".json", route)
	deletedPairWrite(t, owner+"/"+checkpointJournalName+"/"+st.OperationID+".checkpoint-stopped.json", st)
	deletedPairCheck(t, writePersistentPrepared(owner, owned))
	held := inventoryNodeHeld{root: x.root, source: m.p}
	held.capture(t, r)
	deletion := c
	deletion.Action = "delete"
	deletion.OperationID = strings.Repeat("5", 32)
	deletion.IssuedAt = r.Manifest.CreatedAt.Add(time.Minute)
	deletion.SnapshotManifestSHA256 = r.Manifest.SHA256()
	fleet := PersistentFleet{p: Profile{Workspace: x.root}}
	_, err = fleet.Snapshot(t.Context(), deletion)
	deletedPairCheck(t, err)
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	before := strictDamageTree(t, x.root)
	got, err := VerifyDeletedSnapshotHistoryAt(t.Context(), ws)
	deletedPairCheck(t, err)
	if len(got) != 2 || got[0].Capture.SHA256() != c.SHA256() || got[1].Capture.SHA256() != x.record.Command.SHA256() || !slices.Equal(before, strictDamageTree(t, x.root)) {
		t.Fatal("mixed source evidence was incomplete, unordered or modified the workspace")
	}
	warm := RecoveryOwnerClaim{OwnerOperationID: c.DiskOwnerOperationID, ProjectID: c.ProjectID, MachineID: c.SourceMachineID}
	verifyLocalOwners(t, ws, x.record.Command, warm)
	for _, path := range []string{owner + ".json", x.root + "/fleet/" + st.OperationID + ".json"} {
		before := route
		if path == owner+".json" {
			before = original
		}
		changed := before
		changed.RestoreManifestSHA256 = x.record.Manifest.SHA256()
		deletedPairWrite(t, path, changed)
		if _, err := VerifyDeletedSnapshotHistoryAt(t.Context(), ws); err != nil {
			t.Fatal("history verification changed", err)
		}
		if got, err := VerifyDeletedSnapshotOwnersAt(t.Context(), ws); got != nil || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted unbound restore route", path, got, err)
		}
		deletedPairWrite(t, path, before)
	}
	retired := owner + "/" + FleetRetiredRouteFamily + "/" + st.OperationID + ".json"
	deletedPairWrite(t, retired, route)
	for _, remove := range []string{"", x.root + "/fleet/" + st.OperationID + ".json"} {
		if remove != "" {
			deletedPairCheck(t, os.Remove(remove))
		}
		verifyLocalOwners(t, ws, x.record.Command, warm)
		if evidence, err := VerifyDeletedSnapshotHistoryAt(t.Context(), ws); err != nil || len(evidence) != 2 {
			t.Fatal("valid route retirement", err)
		}
	}
	deletedPairCheck(t, os.Remove(owner+".json"))
	x.verify(t, false)
	deletedPairWrite(t, owner+".json", original)
	deletedPairCheck(t, os.Remove(x.prefix+".deleted.json"))
	x.verify(t, false)
}

func TestDeletedSnapshotEvidenceRechecksSubstitution(t *testing.T) {
	x := newDeletedPairFixture(t)
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	r := deletedSnapshotReader{ctx: t.Context(), root: ws, stats: map[string]unix.Stat_t{}}
	name := snapshotArtifactDirectory + "/" + x.record.Command.SnapshotID + ".ready.json"
	raw, err := r.record(name)
	deletedPairCheck(t, err)
	deletedPairCheck(t, r.unchanged())
	// Same contents, different inode. Even without checking the parent
	// directory timestamps the original read must no longer be trusted.
	deletedPairCheck(t, os.WriteFile(x.root+"/replacement", raw, 0600))
	deletedPairCheck(t, os.Rename(x.root+"/replacement", x.root+"/"+name))
	delete(r.stats, snapshotArtifactDirectory)
	if !errors.Is(r.unchanged(), ErrRecoveryRequired) {
		t.Fatal("accepted a replacement after reading the ready record")
	}
}

func TestDeletedSnapshotEvidenceRepeatedOwnerRead(t *testing.T) {
	x := newDeletedPairFixture(t)
	ws, err := os.Open(x.root)
	deletedPairCheck(t, err)
	defer ws.Close()
	r := deletedSnapshotReader{ctx: t.Context(), root: ws, stats: map[string]unix.Stat_t{}}
	name := strings.TrimPrefix(x.route, x.root+"/")
	raw, err := r.record(name)
	deletedPairCheck(t, err)
	r.inventory.metadataBytes = MaxRebootContractBytes
	again, err := r.record(name)
	if err != nil || !slices.Equal(raw, again) {
		t.Fatal("double charged repeated owner", err)
	}
	deletedPairCheck(t, os.Remove(x.route))
	if r.unchanged() == nil {
		t.Fatal("cached read concealed a missing route")
	}
}
