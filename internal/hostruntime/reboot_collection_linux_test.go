//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

type rebootCollectionFixture struct {
	Policy      RebootRecoveryPolicy
	Execution   RebootCollectionExecution
	Observation GenerationObservation
	Request     RecoveryInventoryRequest
	Proc        string
	PrivateKey  []byte
}

const collectionOwner = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const collectionPeer = "cccccccccccccccccccccccccccccccc"

// newRebootCollectionFixture builds a real protected root with a selected
// owner and an unrelated peer, retires the selected owner through the real
// executor, and returns an exact collection execution for a fresh registration.
func newRebootCollectionFixture(t *testing.T) rebootCollectionFixture {
	t.Helper()
	q, add := inventoryFixture(t)
	add(collectionOwner, collectionOwner, 65536)
	add(collectionPeer, collectionPeer, 65537)
	q.Owners = []RecoveryOwnerClaim{{collectionOwner, strings.Repeat("d", 32), strings.Repeat("e", 32)}, {collectionPeer, strings.Repeat("1", 32), strings.Repeat("2", 32)}}
	return rebootCollectionFixtureFor(t, q, RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}})
}

// rebootCollectionFixtureFor retires the selected owner of an already built
// root (owners[0] is collectionOwner, owners[1] collectionPeer) and returns a
// collection execution carrying the given original reservations.
func rebootCollectionFixtureFor(t *testing.T, q RecoveryInventoryRequest, reservations RebootCollectionReservations) rebootCollectionFixture {
	t.Helper()
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	_, _, operations := collectionSelected(g, strings.Repeat("d", 32), strings.Repeat("e", 32))
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("b", 32), NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current, OldGenerationSHA256: q.OldGeneration.hash(), CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	retirement := RebootRetirementCommand{Version: 1, ProjectID: strings.Repeat("d", 32), MachineID: strings.Repeat("e", 32), OperationID: strings.Repeat("6", 32), SelectedOwnerIDs: []string{collectionOwner}, SelectedOperationIDs: operations, Registration: registration, RegistrationSHA256: registration.SHA256(), FenceEpoch: 1, FenceSHA256: strings.Repeat("b", 64), IssuedAt: now, ProcessStateLossAcknowledged: true}
	if !retirement.ValidFor(g) {
		t.Fatal("invalid retirement fixture")
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, retirement.SHA256For(g), q.NodeID, current.hash(), retirement.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(q.Root.AllowedParent.Path, "recovery-state")
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	identity, e := RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	policy := RebootRecoveryPolicy{StateDirectory: state, StateDirectoryIdentity: identity, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
	observe := func(context.Context) (GenerationObservation, error) { return observation, nil }
	retired, e := RetireRegisteredRoot(context.Background(), policy, RebootRetirementExecution{Command: retirement, Graph: g, Grant: grant}, observe)
	if e != nil {
		t.Fatal("retire", e)
	}
	fresh := registration
	fresh.RegistrationID = strings.Repeat("3", 32)
	c := RebootCollectionCommand{Version: 1, OperationID: strings.Repeat("4", 32), ProjectID: retirement.ProjectID, MachineID: retirement.MachineID, RetirementOperationID: retirement.OperationID, RetirementCommandSHA256: RebootRetirementCommandSHA256(retirement), RetirementResultSHA256: RebootRetirementResultSHA256(retired), SelectedOwnerIDs: []string{collectionOwner}, SelectedOperationIDs: operations, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, retirement.ProjectID, retirement.MachineID), Registration: fresh, RegistrationSHA256: fresh.SHA256(), Reservations: reservations, IssuedAt: now, StorageLossAcknowledged: true}
	if !c.ValidFor(g) || !c.MatchesRetirement(retirement, retired) {
		t.Fatal("invalid collection fixture")
	}
	authority := RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g)}
	collectGrant, e := signer.SignCheckpoint(executiongrant.RebootCollectionScope, authority.SHA256(), q.NodeID, current.hash(), c.OperationID, now, now.Add(executiongrant.RebootCollectionMaxLifetime))
	if e != nil {
		t.Fatal(e)
	}
	in := RebootCollectionExecution{Command: c, Graph: g, Authority: authority, Grant: collectGrant}
	if !in.Valid() {
		t.Fatal("invalid execution fixture")
	}
	return rebootCollectionFixture{Policy: policy, Execution: in, Observation: observation, Request: q, Proc: "/proc", PrivateKey: key}
}

func (f rebootCollectionFixture) observe(context.Context) (GenerationObservation, error) {
	return f.Observation, nil
}
func (f rebootCollectionFixture) run(hook func(string)) (RebootCollectionResult, error) {
	return collectRegisteredRoot(context.Background(), f.Policy, f.Execution, f.observe, f.Proc, hook)
}
func (f rebootCollectionFixture) root() string { return f.Request.FleetProfile.Workspace }

// stopAt runs the executor until the named durable boundary, then abandons it
// with a panic. Deferred descriptor closes run, exactly as on process death;
// no in-memory state survives into the replay.
func (f rebootCollectionFixture) stopAt(t *testing.T, stage string) {
	t.Helper()
	type stopped struct{}
	reachedStage := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(stopped); !ok {
					panic(r)
				}
				reachedStage = true
			}
		}()
		f.run(func(s string) {
			if s == stage {
				panic(stopped{})
			}
		})
	}()
	if !reachedStage {
		t.Fatal("stage not reached", stage)
	}
}

func (f rebootCollectionFixture) assertPeerIntact(t *testing.T) {
	t.Helper()
	q := f.Request
	q.Owners = []RecoveryOwnerClaim{q.Owners[1]}
	peer, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal("peer root no longer inventories exactly", e)
	}
	for _, n := range f.Execution.Graph.Nodes {
		if n.OwnerOperationID != collectionPeer {
			continue
		}
		found := false
		for _, m := range peer.Nodes {
			if m.Path == n.Path && m.Identity == n.Identity && m.ContentSHA256 == n.ContentSHA256 {
				found = true
			}
		}
		if !found {
			t.Fatal("peer node changed", n.Path)
		}
	}
}

// assertPeerFilesUnchanged checks the unrelated owner object by object. It is
// used while an interrupted collection's quarantine still (deliberately) makes
// the whole root refuse inventory.
func (f rebootCollectionFixture) assertPeerFilesUnchanged(t *testing.T) {
	t.Helper()
	for _, n := range f.Execution.Graph.Nodes {
		if n.OwnerOperationID != collectionPeer {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(f.root(), n.Path))
		sum := sha256.Sum256(raw)
		if e != nil || inventoryObject(t, filepath.Join(f.root(), n.Path)) != n.Identity || hex.EncodeToString(sum[:]) != n.ContentSHA256 {
			t.Fatal("peer object changed", n.Path, e)
		}
	}
}

func (f rebootCollectionFixture) assertNothingRemoved(t *testing.T) {
	t.Helper()
	graph, e := InspectRecoveryInventory(context.Background(), f.Request)
	if e != nil || graph.SHA256() != f.Execution.Graph.SHA256() {
		t.Fatal("refusal changed retained storage", e)
	}
}

func (f rebootCollectionFixture) assertCollected(t *testing.T, result RebootCollectionResult) {
	t.Helper()
	c, g := f.Execution.Command, f.Execution.Graph
	if !result.ValidFor(c, g) {
		t.Fatal("invalid collection receipt")
	}
	for _, name := range []string{"fleet/" + collectionOwner, "fleet/" + collectionOwner + ".json", rebootCollectionQuarantineName(c.OperationID)} {
		if _, e := os.Lstat(filepath.Join(f.root(), name)); !os.IsNotExist(e) {
			t.Fatal("collected object remains", name, e)
		}
	}
	files := 0
	for _, r := range result.Resources {
		if r.Type == "file" {
			files++
		}
	}
	selected := 0
	for _, n := range g.Nodes {
		if n.OwnerOperationID == collectionOwner {
			selected++
		}
	}
	if files != selected || result.RemovedBytes <= 0 {
		t.Fatal("receipt does not cover the exact registered files", files, selected)
	}
	f.assertPeerIntact(t)
	profile := WithRecoveryState(f.Request.FleetProfile, f.Policy.StateDirectory, f.Policy.StateDirectoryIdentity)
	if recoveryAdmissionFence(profile) == nil {
		t.Fatal("collection reopened ordinary admission")
	}
}

func TestRebootCollectionRemovesExactRegisteredStorage(t *testing.T) {
	f := newRebootCollectionFixture(t)
	result, e := f.run(nil)
	if e != nil {
		t.Fatal(e)
	}
	f.assertCollected(t, result)
	again, e := f.run(nil)
	a, _ := json.Marshal(result)
	b, _ := json.Marshal(again)
	if e != nil || string(a) != string(b) {
		t.Fatal("receipt replay differs", e)
	}
	// The registry keeps the retirement journal and the collection receipt.
	dir := filepath.Join(f.Policy.StateDirectory, rebootRootKey(f.root()))
	for _, name := range []string{f.Execution.Command.RetirementOperationID + ".result.json", f.Execution.Command.OperationID + ".collect-intent.json", f.Execution.Command.OperationID + ".collect-quarantined.json", f.Execution.Command.OperationID + ".collect-result.json"} {
		if _, e := os.Stat(filepath.Join(dir, name)); e != nil {
			t.Fatal("journal missing", name, e)
		}
	}
	// A different collection of the same machine is refused locally.
	other := f
	other.Execution.Command.OperationID = strings.Repeat("5", 32)
	if _, e = other.run(nil); e == nil {
		t.Fatal("second collection accepted")
	}
}

func TestRebootCollectionRefusesBeforeIntent(t *testing.T) {
	journal := func(f rebootCollectionFixture) string {
		return filepath.Join(f.Policy.StateDirectory, rebootRootKey(f.root()), f.Execution.Command.OperationID+".collect-intent.json")
	}
	refused := func(t *testing.T, f rebootCollectionFixture) {
		t.Helper()
		if _, e := f.run(nil); e == nil {
			t.Fatal("collection accepted")
		}
		if _, e := os.Stat(journal(f)); !os.IsNotExist(e) {
			t.Fatal("refusal published intent", e)
		}
	}
	t.Run("tampered-disk-content", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		disk := filepath.Join(f.root(), "fleet", collectionOwner, "persistent-disks", collectionOwner, "jails/firecracker", collectionOwner, "root/root.ext4")
		if e := os.WriteFile(disk, []byte("retained-disX"), 0600); e != nil {
			t.Fatal(e)
		}
		refused(t, f)
		if raw, _ := os.ReadFile(disk); string(raw) != "retained-disX" {
			t.Fatal("tampered disk was touched")
		}
	})
	t.Run("foreign-file", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		foreign := filepath.Join(f.root(), "fleet", collectionOwner, "persistent", "foreign.bin")
		if e := os.WriteFile(foreign, []byte("not registered"), 0600); e != nil {
			t.Fatal(e)
		}
		refused(t, f)
		if raw, _ := os.ReadFile(foreign); string(raw) != "not registered" {
			t.Fatal("foreign file was touched")
		}
	})
	t.Run("hardlink-to-registered-disk", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		disk := filepath.Join(f.root(), "fleet", collectionOwner, "persistent-disks", collectionOwner, "jails/firecracker", collectionOwner, "root/data.ext4")
		outside := filepath.Join(f.Request.Root.AllowedParent.Path, "outside-link")
		if e := os.Link(disk, outside); e != nil {
			t.Fatal(e)
		}
		refused(t, f)
		if raw, _ := os.ReadFile(outside); string(raw) != "retained-disk" {
			t.Fatal("hard-linked data lost")
		}
	})
	t.Run("symlink-owner-directory", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		owner := filepath.Join(f.root(), "fleet", collectionOwner)
		moved := filepath.Join(f.Request.Root.AllowedParent.Path, "moved-owner")
		if e := os.Rename(owner, moved); e != nil {
			t.Fatal(e)
		}
		if e := os.Symlink(moved, owner); e != nil {
			t.Fatal(e)
		}
		refused(t, f)
		if _, e := os.Stat(filepath.Join(moved, "persistent")); e != nil {
			t.Fatal("symlink target touched", e)
		}
	})
	t.Run("missing-retirement-receipt", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		dir := filepath.Join(f.Policy.StateDirectory, rebootRootKey(f.root()))
		if e := os.Rename(filepath.Join(dir, f.Execution.Command.RetirementOperationID+".result.json"), filepath.Join(f.Request.Root.AllowedParent.Path, "held-result")); e != nil {
			t.Fatal(e)
		}
		refused(t, f)
		f.assertNothingRemoved(t)
	})
	t.Run("retirement-grant-scope", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		signer, e := executiongrant.NewSigner(f.PrivateKey)
		if e != nil {
			t.Fatal(e)
		}
		now := time.Now().UTC()
		f.Execution.Grant, e = signer.SignCheckpoint(executiongrant.RebootRetirementScope, f.Execution.Authority.SHA256(), f.Policy.NodeID, f.Observation.SHA256, f.Execution.Command.OperationID, now, now.Add(30*time.Second))
		if e != nil {
			t.Fatal(e)
		}
		refused(t, f)
		f.assertNothingRemoved(t)
	})
	t.Run("old-boot-still-current", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		old := f.Execution.Command.Registration.OldGeneration
		f.Observation = GenerationObservation{Version: 1, Scope: "generation_observation", Generation: old, SHA256: old.hash()}
		refused(t, f)
		f.assertNothingRemoved(t)
	})
	t.Run("runtime-uid-process", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.Proc = fakeProc(t, "Uid:\t65536\t65536\t65536\t65536\n", "")
		refused(t, f)
		f.assertNothingRemoved(t)
	})
	t.Run("mapped-disk", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		disk := filepath.Join(f.root(), "fleet", collectionOwner, "persistent-disks", collectionOwner, "jails/firecracker", collectionOwner, "root/root.ext4")
		id := inventoryObject(t, disk)
		line := "7f0000000000-7f0000001000 r--s 00000000 " + strconv.FormatUint(uint64(unix.Major(id.Device)), 16) + ":" + strconv.FormatUint(uint64(unix.Minor(id.Device)), 16) + " " + strconv.FormatUint(id.Inode, 10) + " /old/root.ext4\n"
		f.Proc = fakeProc(t, "Uid:\t0\t0\t0\t0\n", line)
		refused(t, f)
		f.assertNothingRemoved(t)
	})
}

func fakeProc(t *testing.T, status, maps string) string {
	t.Helper()
	proc := t.TempDir()
	dir := filepath.Join(proc, "4242")
	if e := os.MkdirAll(filepath.Join(dir, "fd"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "status"), []byte("Name:\tfirecracker\n"+status), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "maps"), []byte(maps), 0600); e != nil {
		t.Fatal(e)
	}
	return proc
}

func TestRebootCollectionRefusesTamperAfterIntent(t *testing.T) {
	quarantine := func(f rebootCollectionFixture) string {
		return filepath.Join(f.root(), rebootCollectionQuarantineName(f.Execution.Command.OperationID))
	}
	jail := "persistent-disks/" + collectionOwner + "/jails/firecracker/" + collectionOwner + "/root"
	for _, boundary := range []string{"renames_synced", "quarantined:directory_synced"} {
		t.Run("content-change-"+boundary, func(t *testing.T) {
			f := newRebootCollectionFixture(t)
			f.stopAt(t, boundary)
			disk := filepath.Join(quarantine(f), "owner-"+collectionOwner, jail, "root.ext4")
			st, err := os.Stat(disk)
			if err != nil {
				t.Fatal(err)
			}
			changed := []byte("altered--disk")
			if int64(len(changed)) != st.Size() {
				t.Fatal("fixture size", st.Size())
			}
			if err = os.WriteFile(disk, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.Chtimes(disk, st.ModTime(), st.ModTime()); err != nil {
				t.Fatal(err)
			}
			deleted := false
			_, err = f.run(func(stage string) {
				if strings.HasPrefix(stage, "deleted:") {
					deleted = true
				}
			})
			if err == nil || deleted {
				t.Fatalf("collection advanced after content change: deleted=%v err=%v", deleted, err)
			}
			if raw, err := os.ReadFile(disk); err != nil || string(raw) != string(changed) {
				t.Fatal("changed disk not preserved", err)
			}
			f.assertPeerFilesUnchanged(t)
		})
	}
	t.Run("change-after-proof-before-unlink", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		disk := filepath.Join(quarantine(f), "owner-"+collectionOwner, jail, "root.ext4")
		changed := false
		_, err := f.run(func(stage string) {
			if stage != "quarantined:directory_synced" {
				return
			}
			st, err := os.Stat(disk)
			if err != nil {
				t.Fatal(err)
			}
			// Advance the clock beyond this filesystem's timestamp resolution.
			time.Sleep(10 * time.Millisecond)
			if err = os.WriteFile(disk, []byte("altered--disk"), 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.Chtimes(disk, st.ModTime(), st.ModTime()); err != nil {
				t.Fatal(err)
			}
			changed = true
		})
		if !changed || err == nil {
			t.Fatal("missed post-proof change", err)
		}
		if raw, err := os.ReadFile(disk); err != nil || string(raw) != "altered--disk" {
			t.Fatal("changed disk not preserved", err)
		}
		f.assertPeerFilesUnchanged(t)
	})
	t.Run("foreign-file-in-quarantine", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.stopAt(t, "renamed:owner-"+collectionOwner)
		foreign := filepath.Join(quarantine(f), "owner-"+collectionOwner, "persistent", "foreign")
		if e := os.WriteFile(foreign, []byte("foreign"), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := f.run(nil); e == nil {
			t.Fatal("foreign quarantine content accepted")
		}
		if raw, _ := os.ReadFile(foreign); string(raw) != "foreign" {
			t.Fatal("foreign file deleted")
		}
		if _, e := os.Stat(filepath.Join(quarantine(f), "owner-"+collectionOwner, jail, "root.ext4")); e != nil {
			t.Fatal("planned file deleted before quarantine proof", e)
		}
		f.assertPeerFilesUnchanged(t)
	})
	t.Run("missing-file-before-quarantine-proof", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.stopAt(t, "intent:directory_synced")
		removed := filepath.Join(f.root(), "fleet", collectionOwner, jail, "vmlinux")
		if e := os.Remove(removed); e != nil {
			t.Fatal(e)
		}
		if _, e := f.run(nil); e == nil {
			t.Fatal("unexplained absence accepted")
		}
		f.assertPeerFilesUnchanged(t)
	})
	t.Run("hardlink-after-quarantine-proof", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.stopAt(t, "quarantined:directory_synced")
		disk := filepath.Join(quarantine(f), "owner-"+collectionOwner, jail, "root.ext4")
		outside := filepath.Join(f.Request.Root.AllowedParent.Path, "outside-link")
		if e := os.Link(disk, outside); e != nil {
			t.Fatal(e)
		}
		if _, e := f.run(nil); e == nil {
			t.Fatal("hard-linked disk deleted")
		}
		if raw, e := os.ReadFile(outside); e != nil || string(raw) != "retained-disk" {
			t.Fatal("outside link data lost", e)
		}
		if _, e := os.Stat(disk); e != nil {
			t.Fatal("linked planned name removed", e)
		}
		// Removing the foreign link restores the exact planned state; an
		// explicit repair replay then completes without double removal.
		if e := os.Remove(outside); e != nil {
			t.Fatal(e)
		}
		result, e := f.run(nil)
		if e != nil {
			t.Fatal("replay after link removed", e)
		}
		f.assertCollected(t, result)
	})
	t.Run("symlink-replaces-planned-file", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.stopAt(t, "quarantined:directory_synced")
		target := filepath.Join(f.Request.Root.AllowedParent.Path, "outside-target")
		if e := os.WriteFile(target, []byte("outside"), 0600); e != nil {
			t.Fatal(e)
		}
		planned := filepath.Join(quarantine(f), "owner-"+collectionOwner, jail, "data.ext4")
		if e := os.Remove(planned); e != nil {
			t.Fatal(e)
		}
		if e := os.Symlink(target, planned); e != nil {
			t.Fatal(e)
		}
		if _, e := f.run(nil); e == nil {
			t.Fatal("symlink accepted")
		}
		if raw, e := os.ReadFile(target); e != nil || string(raw) != "outside" {
			t.Fatal("symlink target touched", e)
		}
		if _, e := os.Lstat(planned); e != nil {
			t.Fatal("foreign symlink removed", e)
		}
	})
	t.Run("foreign-file-mid-deletion", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.stopAt(t, "deleted:fleet/"+collectionOwner+"/"+jail+"/root.ext4")
		foreign := filepath.Join(quarantine(f), "owner-"+collectionOwner, "persistent-ownership", "late")
		if e := os.WriteFile(foreign, []byte("late"), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := f.run(nil); e == nil {
			t.Fatal("foreign file accepted mid-deletion")
		}
		if raw, _ := os.ReadFile(foreign); string(raw) != "late" {
			t.Fatal("foreign file deleted")
		}
	})
	t.Run("original-name-reappears", func(t *testing.T) {
		f := newRebootCollectionFixture(t)
		f.stopAt(t, "quarantined:directory_synced")
		if e := os.Mkdir(filepath.Join(f.root(), "fleet", collectionOwner), 0700); e != nil {
			t.Fatal(e)
		}
		if _, e := f.run(nil); e == nil {
			t.Fatal("reappeared original accepted")
		}
	})
}

func TestRebootCollectionCancellationStopsNextMutation(t *testing.T) {
	jail := "fleet/" + collectionOwner + "/persistent-disks/" + collectionOwner + "/jails/firecracker/" + collectionOwner + "/root"
	for _, stage := range []string{
		"quarantine_created",
		"renamed:owner-" + collectionOwner,
		"renames_synced",
		"quarantined:directory_synced",
		"deleted:" + jail + "/data.ext4",
		"deleted:fleet/" + collectionOwner + ".json",
	} {
		t.Run(strings.ReplaceAll(stage, "/", "_"), func(t *testing.T) {
			f := newRebootCollectionFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, err := collectRegisteredRoot(ctx, f.Policy, f.Execution, f.observe, f.Proc, func(s string) {
				if ctx.Err() != nil && s != "renames_synced" {
					t.Fatalf("advanced to %s after cancellation at %s", s, stage)
				}
				if s == stage {
					cancel()
				}
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation at %s, got %v", stage, err)
			}
			f.assertPeerFilesUnchanged(t)
			result, err := f.run(nil)
			if err != nil {
				t.Fatal("retry after cancellation", err)
			}
			f.assertCollected(t, result)
		})
	}
}

func (f *rebootCollectionFixture) renewCollectionGrant(t *testing.T) {
	t.Helper()
	signer, err := executiongrant.NewSigner(f.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f.Execution.Grant, err = signer.SignCheckpoint(executiongrant.RebootCollectionScope, f.Execution.Authority.SHA256(), f.Policy.NodeID, f.Observation.SHA256, f.Execution.Command.OperationID, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
}

func TestRebootCollectionGrantExpiresDuringProgress(t *testing.T) {
	for _, stage := range []string{
		"renamed:owner-" + collectionOwner,
		"renames_synced",
		"deleted:fleet/" + collectionOwner + ".json",
	} {
		t.Run(strings.ReplaceAll(stage, "/", "_"), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newRebootCollectionFixture(t)
				expired := false
				_, err := f.run(func(s string) {
					if expired {
						t.Fatalf("advanced to %s after grant expiry at %s", s, stage)
					}
					if s == stage {
						time.Sleep(time.Until(f.Execution.Grant.Payload.ExpiresAt))
						expired = true
					}
				})
				if !expired || (!errors.Is(err, ErrRecoveryRequired) && !errors.Is(err, context.DeadlineExceeded)) {
					t.Fatalf("expected grant expiry at %s, got %v", stage, err)
				}
				f.assertPeerFilesUnchanged(t)
				f.renewCollectionGrant(t)
				result, err := f.run(nil)
				if err != nil {
					t.Fatal("retry under fresh grant", err)
				}
				f.assertCollected(t, result)
			})
		})
	}
}

func multiReadRebootCollectionFixture(t *testing.T, jail string, size int64) rebootCollectionFixture {
	t.Helper()
	q, add := inventoryFixture(t)
	prepared := add(collectionOwner, collectionOwner, 65536)
	add(collectionPeer, collectionPeer, 65537)
	q.Owners = []RecoveryOwnerClaim{{collectionOwner, strings.Repeat("d", 32), strings.Repeat("e", 32)}, {collectionPeer, strings.Repeat("1", 32), strings.Repeat("2", 32)}}
	// Pin a multi-read disk in both ownership records before retirement.
	root := q.FleetProfile.Workspace

	if err := os.Truncate(filepath.Join(root, "fleet", collectionOwner, jail, "root.ext4"), size); err != nil {
		t.Fatal(err)
	}
	prepared.RootSize = size
	digest, err := prepared.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	base := "fleet/" + collectionOwner + "/persistent-ownership/" + collectionOwner
	var launched LaunchedOwnership
	raw, err := os.ReadFile(filepath.Join(root, base+".launched.json"))
	if err != nil {
		t.Fatal("read launch fixture", err)
	}
	if err := json.Unmarshal(raw, &launched); err != nil {
		t.Fatal(err)
	}
	launched.PreparedSHA256 = digest
	inventoryJSON(t, root, base+".prepared.json", prepared)
	inventoryJSON(t, root, base+".launched.json", launched)
	return rebootCollectionFixtureFor(t, q, RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}})
}

func TestRebootCollectionGrantExpiresDuringQuarantineRead(t *testing.T) {
	const size = 256 << 10
	const jail = "persistent-disks/" + collectionOwner + "/jails/firecracker/" + collectionOwner + "/root"
	for _, start := range []string{"renames_synced", "quarantined:directory_synced", "deleted:fleet/" + collectionOwner + "/" + jail + "/data.ext4"} {
		t.Run(strings.ReplaceAll(start, "/", "_"), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := multiReadRebootCollectionFixture(t, jail, size)
				f.stopAt(t, start)
				readBytes := func(stage string) int {
					s, ok := strings.CutPrefix(stage, "read:root.ext4:")
					if !ok {
						return 0
					}
					n, err := strconv.Atoi(s)
					if err != nil || n <= 0 {
						t.Fatalf("invalid read stage %q", stage)
					}
					return n
				}
				partial := 0
				_, err := f.run(func(stage string) {
					if partial != 0 {
						t.Fatalf("advanced to %s after partial read", stage)
					}
					if partial = readBytes(stage); partial != 0 {
						time.Sleep(time.Until(f.Execution.Grant.Payload.ExpiresAt))
						synctest.Wait()
					}
				})
				if !errors.Is(err, context.DeadlineExceeded) || partial <= 0 || partial >= size {
					t.Fatalf("read %d of %d before expiry, got %v", partial, size, err)
				}
				f.assertPeerFilesUnchanged(t)
				base := filepath.Join(f.Policy.StateDirectory, rebootRootKey(f.root()), f.Execution.Command.OperationID)
				if _, err := os.Stat(base + ".collect-result.json"); !os.IsNotExist(err) {
					t.Fatalf("unexpected receipt after expiry: %v", err)
				}
				_, err = os.Stat(base + ".collect-quarantined.json")
				if start == "renames_synced" && !os.IsNotExist(err) || start != "renames_synced" && err != nil {
					t.Fatalf("marker changed after expiry at %s: %v", start, err)
				}
				t.Logf("expired after %d of %d disk bytes", partial, size)
				f.renewCollectionGrant(t)
				reread := 0
				result, err := f.run(func(stage string) {
					reread += readBytes(stage)
					if strings.HasPrefix(stage, "deleted:") && reread != size {
						t.Fatalf("deleted before full reread: %d bytes", reread)
					}
				})
				if err != nil || reread != size {
					t.Fatalf("retry read %d of %d: %v", reread, size, err)
				}
				f.assertCollected(t, result)
				again, err := f.run(func(stage string) { t.Fatalf("receipt replay advanced to %s", stage) })
				if err != nil || rebootHash("receipt", again) != rebootHash("receipt", result) {
					t.Fatal("unstable receipt", err)
				}
			})
		})
	}
}

func TestRebootCollectionExpiredGrantLeavesRepairableJournal(t *testing.T) {
	f := newRebootCollectionFixture(t)
	f.stopAt(t, "renames_synced")
	signer, e := executiongrant.NewSigner(f.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	expired := f
	now := time.Now().UTC()
	expired.Execution.Grant, e = signer.SignCheckpoint(executiongrant.RebootCollectionScope, f.Execution.Authority.SHA256(), f.Policy.NodeID, f.Observation.SHA256, f.Execution.Command.OperationID, now.Add(-time.Minute), now.Add(-time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = expired.run(nil); e == nil {
		t.Fatal("expired grant continued collection")
	}
	// An explicit repair generation after a second reboot continues from the
	// journal under a grant bound to the new current generation.
	g, c := f.Execution.Graph, f.Execution.Command
	repair := RebootCollectionRepair{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g), Generation: 1, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	authority := RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g), Generation: 1, RepairSHA256: repair.SHA256()}
	second := f.Observation.Generation
	second.BootID = "21234567-89ab-cdef-0123-456789abcdef"
	repaired := f
	repaired.Observation = GenerationObservation{Version: 1, Scope: "generation_observation", Generation: second, SHA256: second.hash()}
	repaired.Execution.Repair = &repair
	repaired.Execution.Authority = authority
	repaired.Execution.Grant, e = signer.SignCheckpoint(executiongrant.RebootCollectionScope, authority.SHA256(), f.Policy.NodeID, second.hash(), c.OperationID, now, now.Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	// The original-generation grant cannot be replayed on the new boot.
	stale := f
	stale.Observation = repaired.Observation
	if _, e = stale.run(nil); e == nil {
		t.Fatal("stale generation grant accepted after reboot")
	}
	result, e := repaired.run(nil)
	if e != nil {
		t.Fatal("repair", e)
	}
	f.assertCollected(t, result)
	if result.CurrentGeneration.BootID != second.BootID {
		t.Fatal("receipt did not bind the repair boot")
	}
}

// Process-death matrix: the child stops (os.Exit, no deferred cleanup) at each
// durable boundary; the parent replays the same authority and must converge
// to one exact receipt with the peer untouched.
func TestRebootCollectionCrashChild(t *testing.T) {
	input := os.Getenv("SHAPEBOX_REBOOT_COLLECTION_INPUT")
	if input == "" {
		t.Skip("subprocess only")
	}
	raw, e := os.ReadFile(input)
	if e != nil {
		t.Fatal(e)
	}
	var f rebootCollectionFixture
	if e = json.Unmarshal(raw, &f); e != nil {
		t.Fatal(e)
	}
	stage := os.Getenv("SHAPEBOX_REBOOT_COLLECTION_STAGE")
	armJournalDeath(t)
	if _, e = f.run(func(s string) {
		if s == stage {
			os.Exit(77)
		}
	}); e != nil {
		t.Fatal(e)
	}
	t.Fatal("crash boundary not reached")
}

func TestRebootCollectionCrashReplayAtEveryDurableBoundary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	writer := []string{"opened", "written", "file_synced", "linked", "directory_synced"}
	var stages []string
	for _, s := range writer {
		stages = append(stages, "intent:"+s)
	}
	stages = append(stages, "quarantine_created", "renamed:owner-"+collectionOwner, "renamed:route-"+collectionOwner+".json", "renames_synced")
	for _, s := range writer {
		stages = append(stages, "quarantined:"+s)
	}
	jail := "fleet/" + collectionOwner + "/persistent-disks/" + collectionOwner + "/jails/firecracker/" + collectionOwner + "/root"
	stages = append(stages, "deleted:"+jail+"/data.ext4", "deleted:"+jail, "deleted:fleet/"+collectionOwner, "deleted:fleet/"+collectionOwner+".json", "quarantine_removed")
	for _, s := range writer {
		stages = append(stages, "result:"+s)
	}
	for _, stage := range stages {
		t.Run(strings.ReplaceAll(stage, "/", "_"), func(t *testing.T) {
			f := newRebootCollectionFixture(t)
			raw, e := json.Marshal(f)
			if e != nil {
				t.Fatal(e)
			}
			input := filepath.Join(t.TempDir(), "collection.json")
			if e = os.WriteFile(input, raw, 0600); e != nil {
				t.Fatal(e)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestRebootCollectionCrashChild$", "-test.v")
			child.Env = append(os.Environ(), "SHAPEBOX_REBOOT_COLLECTION_INPUT="+input, "SHAPEBOX_REBOOT_COLLECTION_STAGE="+stage)
			output, e := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 77 {
				t.Fatalf("child did not stop at %s: %v %s", stage, e, output)
			}
			result, e := f.run(nil)
			if e != nil {
				t.Fatal("replay after crash", e)
			}
			f.assertCollected(t, result)
			again, e := f.run(nil)
			a, _ := json.Marshal(result)
			b, _ := json.Marshal(again)
			if e != nil || string(a) != string(b) {
				t.Fatal("unstable receipt replay", e)
			}
		})
	}
}
