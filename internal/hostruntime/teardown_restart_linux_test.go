//go:build linux

package hostruntime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Use the production disk handoff and stop writer. As in inventoryFixture,
// supply the launch evidence without creating a VM.
func restartTeardownFork(t *testing.T, m *PersistentManager, add func(string, string, uint32) PersistentOwnership, owner, next, stop string, generation int64) {
	t.Helper()
	p := add(owner, next, m.p.UID)
	spec := RestartSpec{OperationID: next, CommandSHA256: p.CommandSHA256, PreviousOperationID: m.active.OperationID,
		PreviousCommandSHA256: m.active.CommandSHA256, DiskOwnerOperationID: owner, Generation: generation}
	launchTeardownRestart(t, m, p, spec, "")
	_, err := m.StopAuthorized(t.Context(), next, p.CommandSHA256, stop)
	deletedPairCheck(t, err)
}

// The SQL fixture admits its next stop only after observing this launch.
func launchTeardownRestart(t *testing.T, m *PersistentManager, p PersistentOwnership, spec RestartSpec, bootID string) {
	t.Helper()
	ws, next := m.p.Workspace, spec.OperationID
	if !spec.valid() || spec.PreviousOperationID != m.active.OperationID || spec.PreviousCommandSHA256 != m.active.CommandSHA256 ||
		m.active.State != "stopped" || p.OperationID != next || p.CommandSHA256 != spec.CommandSHA256 {
		t.Fatal("restart does not follow stopped command")
	}
	root, data, err := sealRetainedPair(t.Context(), m.p, m.active.OperationID)
	deletedPairCheck(t, err)
	r := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: spec,
		ProfileSHA256: profileHash(m.p), RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256,
		Root: root, Data: data, PreparedAt: time.Now().UTC()}
	deletedPairCheck(t, writeRestartPhase(ws, next+".intent.json", r))
	deletedPairCheck(t, prepareRestartHandoffWithClone(t.Context(), m.p, restartPhase{Record: r}, copyCloneForTest))
	deletedPairCheck(t, writeRestartPhase(ws, next+".launch.json", r))
	work := filepath.Join(ws, "persistent-disks", next)
	jail := filepath.Join(work, "jails/firecracker", next, "root")
	p.Work, p.Jail = inventoryObject(t, work), inventoryObject(t, jail)
	p.RootDisk, p.DataDisk = inventoryObject(t, filepath.Join(jail, "root.ext4")), inventoryObject(t, filepath.Join(jail, "data.ext4"))
	p.RootSize, p.DataSize = root.Bytes, data.Bytes
	m.active = PersistentStatus{}
	readInventoryRecord(t, filepath.Join(ws, "persistent", next+".started.json"), &m.active)
	if bootID != "" {
		m.active.GuestBootID, m.active.Evidence.GuestBootID = bootID, bootID
	}
	m.active.StartedAt = time.Now().UTC()
	p.PreparedAtUTC = time.Now().UTC()
	writeTeardownPreparation(t, ws, p)
	initial := m.active
	initial.State, initial.Evidence, initial.GuestBootID = "starting", Evidence{}, ""
	inventoryJSON(t, ws, "persistent/"+next+".intent.json", initial)
	inventoryJSON(t, ws, "persistent/"+next+".started.json", m.active)
	m.session = &teardownShutdown{}
}

func TestTeardownPreviewRestartedFork(t *testing.T) {
	q, add := inventoryFixture(t)
	head := strings.Repeat("c", 32)
	owner := addOrdinaryTeardownPair(t, &q, add, head)
	root := q.FleetProfile.Workspace
	before := deletedOwnerTree(t, root)
	_, err := InspectRecoveryInventory(t.Context(), q)
	requireInventoryRefusal(t, err, RecoveryRefusalDeletedOwnerHistory)
	_, err = InspectTeardownInventory(t.Context(), q)
	requireInventoryRefusal(t, err, RecoveryRefusalDeletedOwnerHistory)
	held, err := os.Open(q.Root.AllowedParent.Path)
	deletedPairCheck(t, err)
	defer held.Close()
	deletedPairCheck(t, unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	_, err = InspectTeardownInventoryLocked(t.Context(), q, held)
	requireInventoryRefusal(t, err, RecoveryRefusalDeletedOwnerHistory)
	graph, err := InspectTeardownPreviewLocked(t.Context(), q, held)
	deletedPairCheck(t, err)
	checkTeardownRegistration(t, q, graph, false)
	if RebootRestoreBindings(graph)[owner].OperationID != owner {
		t.Fatal("restart lost original restore")
	}
	if before != deletedOwnerTree(t, root) {
		t.Fatal("reader changed evidence")
	}
	base := filepath.Join(root, "fleet", owner)
	// A second suffix-only record could otherwise be consumed and folded
	// into a named phase. Test both writer naming conventions.
	for _, leaf := range []string{head + ".prepared.json", owner + ".retired.json"} {
		path := filepath.Join(base, "persistent-lineage", leaf)
		raw, err := os.ReadFile(path)
		deletedPairCheck(t, err)
		extra := filepath.Join(base, "persistent-lineage", leaf[32:])
		deletedPairCheck(t, os.WriteFile(extra, raw, 0600))
		_, err = InspectTeardownPreviewLocked(t.Context(), q, held)
		requireInventoryRefusal(t, err, RecoveryRefusalRestoreRecord)
		deletedPairCheck(t, os.Remove(extra))
		deletedPairCheck(t, os.WriteFile(path, append(raw, '\n'), 0600))
		_, err = InspectTeardownPreviewLocked(t.Context(), q, held)
		requireInventoryRefusal(t, err, RecoveryRefusalRestoreRecord)
		deletedPairCheck(t, os.WriteFile(path, raw, 0600))
	}
	for _, op := range []string{owner, head} {
		path := filepath.Join(base, "persistent-ownership", op+".launched.json")
		var launch LaunchedOwnership
		readInventoryRecord(t, path, &launch)
		late := launch
		late.LaunchedAt = time.Now().UTC().Add(time.Hour)
		deletedPairWrite(t, path, late)
		_, err = InspectTeardownPreviewLocked(t.Context(), q, held)
		requireInventoryRefusal(t, err, RecoveryRefusalRestoreRecord)
		deletedPairWrite(t, path, launch)
	}
	_, err = InspectTeardownPreviewLocked(t.Context(), q, held)
	deletedPairCheck(t, err)
	deletedPairCheck(t, os.Remove(filepath.Join(base, "persistent", head+".stop-intent.json")))
	_, err = InspectTeardownPreviewLocked(t.Context(), q, held)
	requireInventoryRefusal(t, err, RecoveryRefusalRestoreRecord)
}
