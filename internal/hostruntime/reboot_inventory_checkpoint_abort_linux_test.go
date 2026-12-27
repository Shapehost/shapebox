//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// abortedCheckpointInventory is a real protected root whose warm resume was
// refused before its claim and fenced by the production refusal probe and
// abort executor (CKP-102). With damage set, the refusal is the accepted D1
// integrity refusal of a same-inode corruption of that published payload.
type abortedCheckpointInventory struct {
	q      RecoveryInventoryRequest
	fleet  *PersistentFleet
	resume ResumeCommand
	abort  CheckpointAbortResult
}

func (f abortedCheckpointInventory) base() string {
	return filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.q.Owners[0].OwnerOperationID)
}
func (f abortedCheckpointInventory) id() string { return f.resume.Identity.OperationID }
func (f abortedCheckpointInventory) rel(name string) string {
	return "fleet/" + f.q.Owners[0].OwnerOperationID + "/" + name
}
func (f abortedCheckpointInventory) checkpointFile(name string) string {
	return filepath.Join(f.base(), "checkpoint-artifacts", f.resume.Manifest.CheckpointID, name)
}

// newAbortedCheckpointInventory publishes a real checkpoint, writes the warm
// alias Resume reserves before verification (unless unrouted), optionally
// corrupts one byte of the published memory or state inode in place, and
// runs the real refusal probe and abort executor under the fleet's
// prelaunch manager. Compatibility is observed through a fixed observer: a
// changed microcode fingerprint for the incompatible refusal, the exact
// resume compatibility for the integrity refusal.
func newAbortedCheckpointInventory(t *testing.T, damage string, routed bool) abortedCheckpointInventory {
	t.Helper()
	// A refusal probe binds the control-plane machine command digest.
	inventoryFixtureMachineCommandSHA256 = strings.Repeat("9", 64)
	t.Cleanup(func() { inventoryFixtureMachineCommandSHA256 = "" })
	q, _, claimed, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, false)
	resume := claimed.Command
	root := q.FleetProfile.Workspace
	f := abortedCheckpointInventory{q: q, resume: resume}
	if !routed {
		if e := os.Remove(filepath.Join(root, "fleet", resume.Identity.OperationID+".json")); e != nil {
			t.Fatal(e)
		}
	}
	if damage != "" {
		changeIntegrityByte(t, f.checkpointFile(damage))
	}
	fleet := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	f.fleet = fleet
	current := resume.CurrentCompatibility
	if damage == "" {
		current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
	}
	observe := func(context.Context, Profile) (checkpoint.Compatibility, error) { return current, nil }
	m, done, call, e := fleet.checkpointPrelaunchManager(context.Background(), resume)
	if e != nil {
		t.Fatal("prelaunch manager", e)
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(fleet)
	now := time.Now().UTC()
	probe := CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: resume, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
	refusal, e := m.probeCheckpointResumeRefusal(call, probe, observe)
	if e != nil || !refusal.ValidFor(probe) || (refusal.Integrity != nil) != (damage != "") {
		t.Fatal("refusal probe", e)
	}
	c := CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("9", 32), Resume: resume, Refusal: refusal, IssuedAt: time.Now().UTC()}
	if !c.Valid() {
		t.Fatal("invalid abort command")
	}
	out, e := m.abortCheckpointReceipt(call, c, observe, nil)
	if e != nil || !out.Result.ValidFor(c) {
		t.Fatal("abort", e)
	}
	f.abort = out.Result
	return f
}

type inventoryTreeEntry struct {
	mode     fs.FileMode
	dev, ino uint64
	size     int64
	mtime    unix.Timespec
	ctime    unix.Timespec
	uid, gid uint32
	digest   string
}

// inventoryTree records every object under root: identity, metadata, ctime
// (which any write, chmod, chown, link or rename changes) and content.
func inventoryTree(t *testing.T, root string) map[string]inventoryTreeEntry {
	t.Helper()
	out := map[string]inventoryTreeEntry{}
	e := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if e := unix.Lstat(name, &st); e != nil {
			return e
		}
		entry := inventoryTreeEntry{mode: d.Type(), dev: uint64(st.Dev), ino: st.Ino, size: st.Size, mtime: st.Mtim, ctime: st.Ctim, uid: st.Uid, gid: st.Gid}
		if d.Type().IsRegular() {
			file, e := os.Open(name)
			if e != nil {
				return e
			}
			h := sha256.New()
			_, e = io.Copy(h, file)
			file.Close()
			if e != nil {
				return e
			}
			entry.digest = hex.EncodeToString(h.Sum(nil))
		}
		out[name] = entry
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func requireAbortInventoryRefusal(t *testing.T, q RecoveryInventoryRequest, reason string) {
	t.Helper()
	_, e := InspectRecoveryInventory(context.Background(), q)
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("accepted or untyped: %v", e)
	}
	if reason != "" && refusal.Reason != reason {
		t.Fatalf("reason %q (%s), want %q", refusal.Reason, refusal.Path, reason)
	}
}

func inventoryNode(g RecoveryGraph, path string) (RecoveryGraphNode, bool) {
	for _, n := range g.Nodes {
		if n.Path == path {
			return n, true
		}
	}
	return RecoveryGraphNode{}, false
}

// TestRebootInventoryAcceptsD1IntegrityAbort is the CKP-102 end-to-end case:
// the accepted D1 recovery's same-inode corruption, strict warm refusal
// before claim, integrity diagnosis and durable abort, then the reboot
// inventory of the old root. The root is registrable, the damaged bytes are
// represented exactly as the abort observed them, nothing changes on disk,
// and the checkpoint stays non-resumable.
func TestRebootInventoryAcceptsD1IntegrityAbort(t *testing.T) {
	for _, damage := range []string{checkpoint.MemoryFileName, checkpoint.StateFileName} {
		for _, routed := range []bool{true, false} {
			name := damage
			if !routed {
				name += "/unrouted"
			}
			t.Run(name, func(t *testing.T) {
				f := newAbortedCheckpointInventory(t, damage, routed)
				evidence := f.abort.Command.Refusal.Integrity
				if evidence == nil {
					t.Fatal("not an integrity abort")
				}
				before := inventoryTree(t, f.q.Root.AllowedParent.Path)
				g, e := InspectRecoveryInventory(context.Background(), f.q)
				if e != nil {
					t.Fatal("D1-recovered root refused", e)
				}
				if !g.Valid() || len(g.Owners) != 1 {
					t.Fatal("invalid graph")
				}
				second, e := InspectRecoveryInventory(context.Background(), f.q)
				if e != nil || second.SHA256() != g.SHA256() {
					t.Fatal("read-only replay differs", e)
				}
				after := inventoryTree(t, f.q.Root.AllowedParent.Path)
				if len(before) != len(after) {
					t.Fatalf("object count changed %d -> %d", len(before), len(after))
				}
				for name, entry := range before {
					if after[name] != entry {
						t.Fatalf("inventory changed %s", name)
					}
				}
				intent, receipt := f.rel("persistent-checkpoints/"+f.id()+".abort-intent.json"), f.rel("persistent-checkpoints/"+f.id()+".aborted.json")
				if n, ok := inventoryNode(g, intent); !ok || n.Kind != "intent" {
					t.Fatal("abort intent node", n.Kind)
				}
				if n, ok := inventoryNode(g, receipt); !ok || n.Kind != "result" {
					t.Fatal("abort receipt node", n.Kind)
				}
				m := f.resume.Manifest
				for _, item := range []struct {
					name     string
					observed checkpoint.ArtifactObservation
					manifest checkpoint.Artifact
				}{{checkpoint.MemoryFileName, evidence.Memory, m.Artifacts.Memory}, {checkpoint.StateFileName, evidence.State, m.Artifacts.State}} {
					path := f.rel("checkpoint-artifacts/" + m.CheckpointID + "/" + item.name)
					n, ok := inventoryNode(g, path)
					if !ok || n.Kind != "artifact" || n.ContentSHA256 != item.observed.ObservedSHA256 || n.Identity.Inode != item.observed.Inode {
						t.Fatal("damaged payload not represented as observed", item.name)
					}
					if (item.name == damage) == (n.ContentSHA256 == item.manifest.SHA256) {
						t.Fatal("payload digest does not reflect the damage", item.name)
					}
					if !inventoryHasEdge(g, "command_parent", path, receipt) {
						t.Fatal("payload not bound to the abort receipt", item.name)
					}
				}
				for _, edge := range [][2]string{{receipt, intent}, {intent, f.rel("persistent-checkpoints/" + m.Source.SuspendOperationID + ".suspended.json")}} {
					if !inventoryHasEdge(g, "command_parent", edge[0], edge[1]) {
						t.Fatal("missing abort edge", edge)
					}
				}
				if routed != inventoryHasEdge(g, "command_parent", intent, "fleet/"+f.id()+".json") {
					t.Fatal("alias route binding")
				}
				// Non-resumable: the fence still refuses this resume, the
				// projection still holds the abort (which refuses every
				// other warm attempt), and strict verification still fails.
				if checkpointResumeFence(filepath.Join(f.base(), "persistent-checkpoints"), f.id()) == nil {
					t.Fatal("abort fence lifted")
				}
				manager, done, call, e := f.fleet.checkpointPrelaunchManager(context.Background(), f.resume)
				if e != nil {
					t.Fatal("prelaunch manager", e)
				}
				projection, e := readCheckpointProjection(call, manager.p)
				done()
				manager.releasePrelaunchBorrowedLock(f.fleet)
				if e != nil || len(projection.aborted) != 1 || projection.active {
					t.Fatal("abort projection", e)
				}
				store, e := openTestOwnedCheckpointStore(filepath.Join(f.base(), "checkpoint-artifacts"))
				if e != nil {
					t.Fatal(e)
				}
				defer store.Close()
				if _, e = store.Verify(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
					t.Fatal("damaged checkpoint verifies")
				}
			})
		}
	}
}

// TestRebootInventoryAcceptsIncompatiblePreclaimAbort covers the other abort
// classification: no integrity evidence, so every payload equals the
// manifest.
func TestRebootInventoryAcceptsIncompatiblePreclaimAbort(t *testing.T) {
	f := newAbortedCheckpointInventory(t, "", true)
	if f.abort.Command.Refusal.Integrity != nil {
		t.Fatal("unexpected integrity evidence")
	}
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("aborted root refused", e)
	}
	m := f.resume.Manifest
	n, ok := inventoryNode(g, f.rel("checkpoint-artifacts/"+m.CheckpointID+"/"+checkpoint.MemoryFileName))
	if !ok || n.ContentSHA256 != m.Artifacts.Memory.SHA256 || inventoryHasEdge(g, "command_parent", n.Path, f.rel("persistent-checkpoints/"+f.id()+".aborted.json")) {
		t.Fatal("intact payload binding")
	}
	if checkpointResumeFence(filepath.Join(f.base(), "persistent-checkpoints"), f.id()) == nil {
		t.Fatal("abort fence lifted")
	}
}

// TestRebootInventoryRefusesTamperedCheckpointAbort changes one fact of an
// executor-written abort closure at a time. Each must fail closed, with the
// typed reason when one exists.
func TestRebootInventoryRefusesTamperedCheckpointAbort(t *testing.T) {
	intentFile := func(f abortedCheckpointInventory) string {
		return filepath.Join(f.base(), "persistent-checkpoints", f.id()+".abort-intent.json")
	}
	receiptFile := func(f abortedCheckpointInventory) string {
		return filepath.Join(f.base(), "persistent-checkpoints", f.id()+".aborted.json")
	}
	// forgeEvidence rewrites the evidence of both records consistently, so
	// only the evidence's own verification can refuse it.
	forgeEvidence := func(t *testing.T, f abortedCheckpointInventory, change func(*checkpoint.DiskRecoveryEvidence)) {
		c := f.abort.Command
		x := *c.Refusal.Integrity
		change(&x)
		c.Refusal.Integrity = &x
		if !c.Valid() {
			t.Fatal("forged command invalid")
		}
		r := f.abort
		r.Command = c
		r.FenceSHA256 = c.FenceSHA256()
		if !r.ValidFor(c) {
			t.Fatal("forged receipt invalid")
		}
		inventoryJSON(t, f.base(), "persistent-checkpoints/"+f.id()+".abort-intent.json", c)
		inventoryJSON(t, f.base(), "persistent-checkpoints/"+f.id()+".aborted.json", r)
	}
	// forgeAbort writes a self-consistent abort pair whose resume command
	// was changed: the probe, its digest and the fence are recomputed, so
	// every record validates on its own and only the inventory's bindings
	// can refuse it. The original pair is kept only when keep is set.
	forgeAbort := func(t *testing.T, f abortedCheckpointInventory, keep bool, change func(*CheckpointAbortCommand)) {
		c := f.abort.Command
		change(&c)
		c.Refusal.Probe.Resume = c.Resume
		c.Refusal.RequestSHA256 = c.Refusal.Probe.SHA256()
		if !c.Refusal.ValidFor(c.Refusal.Probe) || !c.Valid() {
			t.Fatal("forged command invalid")
		}
		r := f.abort
		r.Command = c
		r.FenceSHA256 = c.FenceSHA256()
		r.SourceExit = c.Refusal.SourceExit
		if !r.ValidFor(c) {
			t.Fatal("forged receipt invalid")
		}
		if !keep {
			os.Remove(intentFile(f))
			os.Remove(receiptFile(f))
			os.Remove(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"))
		}
		id := c.Resume.Identity.OperationID
		inventoryJSON(t, f.base(), "persistent-checkpoints/"+id+".abort-intent.json", c)
		inventoryJSON(t, f.base(), "persistent-checkpoints/"+id+".aborted.json", r)
	}
	cases := []struct {
		name   string
		damage string
		reason string
		change func(t *testing.T, f abortedCheckpointInventory)
	}{
		{"consistent-foreign-profile", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRecord, func(t *testing.T, f abortedCheckpointInventory) {
			forgeAbort(t, f, false, func(c *CheckpointAbortCommand) { c.Resume.ProfileSHA256 = strings.Repeat("6", 64) })
		}},
		{"consistent-foreign-source-exit", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortBinding, func(t *testing.T, f abortedCheckpointInventory) {
			forgeAbort(t, f, false, func(c *CheckpointAbortCommand) { c.Refusal.SourceExit.ReceiptSHA256 = strings.Repeat("6", 64) })
		}},
		{"second-abort", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortMultiple, func(t *testing.T, f abortedCheckpointInventory) {
			forgeAbort(t, f, true, func(c *CheckpointAbortCommand) { c.Resume.Identity.OperationID = strings.Repeat("6", 32) })
		}},
		{"aborted-without-intent", checkpoint.MemoryFileName, RecoveryRefusalIncompleteCheckpointAbort, func(t *testing.T, f abortedCheckpointInventory) {
			os.Remove(intentFile(f))
		}},
		{"intent-without-receipt", checkpoint.MemoryFileName, RecoveryRefusalIncompleteCheckpointAbort, func(t *testing.T, f abortedCheckpointInventory) {
			os.Remove(receiptFile(f))
		}},
		{"receipt-completion-time", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRecord, func(t *testing.T, f abortedCheckpointInventory) {
			var r CheckpointAbortResult
			rewriteInventoryJSON(t, receiptFile(f), &r, func() { r.CompletedAt = r.Command.IssuedAt.Add(-time.Second) })
		}},
		{"receipt-fence", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRecord, func(t *testing.T, f abortedCheckpointInventory) {
			var r CheckpointAbortResult
			rewriteInventoryJSON(t, receiptFile(f), &r, func() { r.FenceSHA256 = strings.Repeat("4", 64) })
		}},
		{"intent-substituted", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRecord, func(t *testing.T, f abortedCheckpointInventory) {
			var c CheckpointAbortCommand
			rewriteInventoryJSON(t, intentFile(f), &c, func() { c.OperationID = strings.Repeat("5", 32) })
		}},
		{"intent-profile", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRecord, func(t *testing.T, f abortedCheckpointInventory) {
			var c CheckpointAbortCommand
			rewriteInventoryJSON(t, intentFile(f), &c, func() { c.Resume.ProfileSHA256 = strings.Repeat("6", 64) })
		}},
		{"evidence-provenance-hash", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortIntegrity, func(t *testing.T, f abortedCheckpointInventory) {
			forgeEvidence(t, f, func(e *checkpoint.DiskRecoveryEvidence) { e.ProvenanceSHA256 = strings.Repeat("7", 64) })
		}},
		{"evidence-foreign-inode", checkpoint.StateFileName, RecoveryRefusalCheckpointAbortIntegrity, func(t *testing.T, f abortedCheckpointInventory) {
			forgeEvidence(t, f, func(e *checkpoint.DiskRecoveryEvidence) { e.State.Inode++ })
		}},
		{"evidence-observed-digest", checkpoint.MemoryFileName, "artifact identity", func(t *testing.T, f abortedCheckpointInventory) {
			forgeEvidence(t, f, func(e *checkpoint.DiskRecoveryEvidence) { e.Memory.ObservedSHA256 = strings.Repeat("7", 64) })
		}},
		{"damaged-again-after-abort", checkpoint.MemoryFileName, "", func(t *testing.T, f abortedCheckpointInventory) {
			file, e := os.OpenFile(f.checkpointFile(checkpoint.MemoryFileName), os.O_RDWR, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer file.Close()
			if _, e = file.WriteAt([]byte{0x5a}, 1); e != nil {
				t.Fatal(e)
			}
		}},
		{"repaired-after-abort", checkpoint.StateFileName, "", func(t *testing.T, f abortedCheckpointInventory) {
			// Restoring the original byte is not adopted: the retained
			// bytes must be exactly the observed ones.
			changeIntegrityByte(t, f.checkpointFile(checkpoint.StateFileName))
		}},
		{"ownership-claimed-after-abort", "", RecoveryRefusalCheckpointAbortOwnership, func(t *testing.T, f abortedCheckpointInventory) {
			store, e := openTestOwnedCheckpointStore(filepath.Join(f.base(), "checkpoint-artifacts"))
			if e != nil {
				t.Fatal(e)
			}
			defer store.Close()
			m := f.resume.Manifest
			if _, _, e = store.ClaimResume(context.Background(), m.CheckpointID, m.SHA256(), f.resume.ResumeIdentity(), m.Compatibility); e != nil {
				t.Fatal("store claim", e)
			}
		}},
		{"resume-intent", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortLaunch, func(t *testing.T, f abortedCheckpointInventory) {
			inventoryJSON(t, f.base(), "persistent-checkpoints/"+f.id()+".resume-intent.json", f.resume)
		}},
		{"runtime-storage", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortLaunch, func(t *testing.T, f abortedCheckpointInventory) {
			if e := os.MkdirAll(filepath.Join(f.base(), "persistent-disks", f.id()), 0700); e != nil {
				t.Fatal(e)
			}
		}},
		{"route-substituted", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRoute, func(t *testing.T, f abortedCheckpointInventory) {
			var route fleetEntry
			rewriteInventoryJSON(t, filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"), &route, func() { route.CommandSHA256 = strings.Repeat("6", 64) })
		}},
		// #675 review: an abort executed on another (stale) boot of the same
		// node, forged consistently through manifest, resume, refusal and
		// source exit, binds no retained suspended checkpoint of this boot.
		{"consistent-stale-boot", "", RecoveryRefusalCheckpointAbortBinding, func(t *testing.T, f abortedCheckpointInventory) {
			forgeAbort(t, f, false, func(c *CheckpointAbortCommand) {
				boot := []byte(c.Resume.Manifest.Compatibility.HostBootID)
				if boot[len(boot)-1] == '0' {
					boot[len(boot)-1] = '1'
				} else {
					boot[len(boot)-1] = '0'
				}
				stale := string(boot)
				c.Resume.Manifest.Compatibility.HostBootID = stale
				c.Resume.ManifestSHA256 = c.Resume.Manifest.SHA256()
				c.Resume.CurrentCompatibility.HostBootID = stale
				c.Refusal.CurrentCompatibility.HostBootID = stale
				c.Refusal.SourceExit.Runtime.HostBootID = stale
			})
		}},
		// The abort operation is mutation authority, never a runtime: a
		// fleet route under its ID is refused even when it copies the alias.
		{"abort-operation-routed", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRoute, func(t *testing.T, f abortedCheckpointInventory) {
			var route fleetEntry
			fleetDir := filepath.Join(f.q.FleetProfile.Workspace, "fleet")
			raw, e := os.ReadFile(filepath.Join(fleetDir, f.id()+".json"))
			if e != nil || decode(raw, &route) != nil {
				t.Fatal("alias route", e)
			}
			route.OperationID = f.abort.Command.OperationID
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+route.OperationID+".json", route)
		}},
		// A receipt is bound to its file name: the exact receipt under
		// another resume's name is not that resume's abort.
		{"receipt-renamed", checkpoint.MemoryFileName, RecoveryRefusalCheckpointAbortRecord, func(t *testing.T, f abortedCheckpointInventory) {
			if e := os.Rename(receiptFile(f), filepath.Join(f.base(), "persistent-checkpoints", strings.Repeat("6", 32)+".aborted.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"unknown-phase", checkpoint.MemoryFileName, "unsupported checkpoint phase", func(t *testing.T, f abortedCheckpointInventory) {
			inventoryJSON(t, f.base(), "persistent-checkpoints/"+f.id()+".abort-extra.json", f.abort)
		}},
		{"symlinked-receipt", checkpoint.MemoryFileName, "", func(t *testing.T, f abortedCheckpointInventory) {
			if e := os.Rename(receiptFile(f), receiptFile(f)+".moved"); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(f.id()+".aborted.json.moved", receiptFile(f)); e != nil {
				t.Fatal(e)
			}
		}},
		{"hardlinked-intent", checkpoint.MemoryFileName, "", func(t *testing.T, f abortedCheckpointInventory) {
			if e := os.Link(intentFile(f), filepath.Join(f.base(), "persistent-checkpoints", "x.json")); e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newAbortedCheckpointInventory(t, c.damage, true)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("unmodified fixture refused", e)
			}
			c.change(t, f)
			requireAbortInventoryRefusal(t, f.q, c.reason)
		})
	}
}

// TestRebootInventoryRefusesColdRecoveryAndFenceUnderQ6 pins that every cold
// recovery record and the reserved damage fence stay refused with a typed
// reason naming CKP-10 Q6, and that a checkpoint-deletions record the delete
// writer cannot have left (here the abort receipt in place of the command)
// is an unfinished checkpoint delete (CKP-102 CD1: the family itself is
// accepted only as a completed delete).
func TestRebootInventoryRefusesColdRecoveryAndFenceUnderQ6(t *testing.T) {
	type write func(t *testing.T, f abortedCheckpointInventory)
	record := func(leaf string) write {
		return func(t *testing.T, f abortedCheckpointInventory) {
			inventoryJSON(t, f.base(), "persistent-checkpoints/"+leaf, f.abort)
		}
	}
	family := func(name, leaf string) write {
		return func(t *testing.T, f abortedCheckpointInventory) {
			inventoryJSON(t, f.base(), name+"/"+leaf, f.abort)
		}
	}
	cases := map[string]struct {
		write  write
		reason string
	}{
		"damage-claim": {record(strings.Repeat("f", 32) + damageClaimSuffix), RecoveryRefusalDamageFence},
		"damage-fence": {record(strings.Repeat("f", 32) + ".damage-fenced.json"), RecoveryRefusalDamageFence},
		"cleanup":      {family("checkpoint-deletions", "intent.json"), RecoveryRefusalUnfinishedCheckpointDeletion},
	}
	for _, suffix := range inventoryColdRecoveryPhases {
		cases["source"+suffix] = struct {
			write  write
			reason string
		}{record(strings.Repeat("f", 32) + suffix), RecoveryRefusalColdRecoveryHistory}
	}
	for _, name := range []string{damageAllocationJournal, "checkpoint-cold-recovery", "checkpoint-cold-launch-recovery", "checkpoint-cold-contained-recovery", "checkpoint-cold-disposal"} {
		cases["target-"+name] = struct {
			write  write
			reason string
		}{family(name, strings.Repeat("1", 32)+".json"), RecoveryRefusalColdRecoveryHistory}
	}
	f := newAbortedCheckpointInventory(t, checkpoint.MemoryFileName, true)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			before := inventoryTree(t, f.q.Root.AllowedParent.Path)
			c.write(t, f)
			requireAbortInventoryRefusal(t, f.q, c.reason)
			// Restore the exact accepted root for the next case.
			for path := range inventoryTree(t, f.q.Root.AllowedParent.Path) {
				if _, ok := before[path]; !ok {
					if e := os.RemoveAll(path); e != nil && !os.IsNotExist(e) {
						t.Fatal(e)
					}
				}
			}
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("restored root refused", e)
			}
		})
	}
}
