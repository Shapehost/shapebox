//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// retiredResumeInventory is a real protected root whose claimed warm resume
// never launched and was retired (and optionally disposed) by the production
// executors, not by hand-written records.
type retiredResumeInventory struct {
	q        RecoveryInventoryRequest
	fleet    *PersistentFleet
	retired  CheckpointResumeRetirementResult
	disposed *CheckpointResumeDisposalResult
	add      func(string, string, uint32) PersistentOwnership
	payload  func(string, int64, os.FileMode) checkpoint.Artifact
}

func (f retiredResumeInventory) base() string {
	return filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.q.Owners[0].OwnerOperationID)
}
func (f retiredResumeInventory) id() string { return f.retired.Command.Resume.Identity.OperationID }

// newRetiredResumeInventory stages a partial copy (unless empty), runs the
// real never-launched retirement executor and, when dispose is set, the real
// disposal executor.
func newRetiredResumeInventory(t *testing.T, empty, dispose bool) retiredResumeInventory {
	t.Helper()
	return newRetiredResumeInventoryConfigured(t, nil, empty, dispose)
}

// newRetiredResumeInventoryConfigured is newRetiredResumeInventory with the
// inventory request configured before the checkpoint is published.
func newRetiredResumeInventoryConfigured(t *testing.T, configure func(*RecoveryInventoryRequest), empty, dispose bool) retiredResumeInventory {
	t.Helper()
	return newRetiredResumeInventoryHooked(t, configure, empty, dispose, nil)
}

// newRetiredResumeInventoryHooked runs before, if set, on the configured
// fleet and the retirement command just before the real retirement executor.
func newRetiredResumeInventoryHooked(t *testing.T, configure func(*RecoveryInventoryRequest), empty, dispose bool, before func(*PersistentFleet, CheckpointResumeRetirementCommand)) retiredResumeInventory {
	t.Helper()
	q, _, claimed, payload, add := inventoryCheckpointFixture(t, configure, false)
	resume := claimed.Command
	owner := q.Owners[0].OwnerOperationID
	root := q.FleetProfile.Workspace
	workspace := filepath.Join(root, "fleet", owner)
	id := resume.Identity.OperationID
	if !empty {
		stage := filepath.Join(workspace, "persistent-disks", id)
		if e := os.MkdirAll(filepath.Join(stage, "jails", "empty"), 0700); e != nil {
			t.Fatal(e)
		}
		for name, body := range map[string]string{"partial-memory.bin": "retain exactly", "jails/clone.ext4": "partial clone"} {
			file := filepath.Join(stage, name)
			if e := os.WriteFile(file, []byte(body), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chown(file, 65536, 65536); e != nil {
				t.Fatal(e)
			}
		}
	}
	helperDir := filepath.Join(q.Root.AllowedParent.Path, "historical-helper")
	if e := os.Mkdir(helperDir, 0700); e != nil {
		t.Fatal(e)
	}
	helper := filepath.Join(helperDir, "historical-node-agent")
	helperBytes := []byte("audited fixture helper")
	if e := os.WriteFile(helper, helperBytes, 0700); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(helperBytes)
	f := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	store, e := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	ownership, e := store.Ownership(context.Background(), resume.Manifest.CheckpointID, resume.ManifestSHA256)
	store.Close()
	if e != nil {
		t.Fatal(e)
	}
	c := CheckpointResumeRetirementCommand{Version: 1, OperationID: strings.Repeat("1", 32), Resume: resume, ExpectedOwnership: ownership, IssuedAt: time.Now().UTC(), HistoricalHelperSHA256: hex.EncodeToString(sum[:]), HistoricalProvenanceSHA256: strings.Repeat("8", 64)}
	if !c.Valid() {
		t.Fatal("invalid retirement command fixture")
	}
	policy := CheckpointResumeRetirementPolicy{Version: 1, Contract: "prepare-ownership-before-start-v1", HistoricalHelperPath: helper, HistoricalHelperSHA256: c.HistoricalHelperSHA256, HistoricalProvenanceSHA256: c.HistoricalProvenanceSHA256}
	if e = f.ConfigureCheckpointResumeRetirementPolicy(policy); e != nil {
		t.Fatal(e)
	}
	if before != nil {
		before(f, c)
	}
	execution := prepareClaimedFixture(t, f, c)
	retired, e := f.RetireCheckpointResume(context.Background(), execution)
	if e != nil {
		t.Fatal("retire", e)
	}
	out := retiredResumeInventory{q: q, fleet: f, retired: retired, add: add, payload: payload}
	if dispose {
		disposal := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: retired, IssuedAt: time.Now().UTC()}
		result, e := f.DisposeCheckpointResume(context.Background(), prepareDisposalFixture(t, f, disposal))
		if e != nil {
			t.Fatal("dispose", e)
		}
		out.disposed = &result
	}
	return out
}

func inventoryNodes(g RecoveryGraph, kind string) []RecoveryGraphNode {
	var out []RecoveryGraphNode
	for _, n := range g.Nodes {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}
func inventoryHasEdge(g RecoveryGraph, kind, from, to string) bool {
	for _, e := range g.Edges {
		if e.Kind == kind && e.From == from && e.To == to {
			return true
		}
	}
	return false
}

func TestRebootInventoryAcceptsRetiredNeverLaunchedResume(t *testing.T) {
	f := newRetiredResumeInventory(t, false, false)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("retired resume refused", e)
	}
	again, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || again.SHA256() != g.SHA256() {
		t.Fatal("read-only replay differs", e)
	}
	base := "fleet/" + f.q.Owners[0].OwnerOperationID + "/"
	id := f.id()
	quarantined := inventoryNodes(g, "quarantine")
	if len(quarantined) != 2 {
		t.Fatalf("quarantined copy not fully registered: %d", len(quarantined))
	}
	plan := base + "checkpoint-resume-retirements/" + id + ".json"
	for _, n := range quarantined {
		if !strings.HasPrefix(n.Path, base+"checkpoint-resume-quarantine/"+id+"/") || n.UID != 65536 || !inventoryHasEdge(g, "command_parent", n.Path, plan) {
			t.Fatal("quarantined object not bound to its plan", n.Path)
		}
	}
	receipt := base + "persistent-checkpoints/" + id + ".resume-retired.json"
	ownership := base + "checkpoint-artifacts/" + f.retired.Command.Resume.Manifest.CheckpointID + ".ownership.json"
	for _, edge := range [][2]string{
		{base + "persistent-checkpoints/" + id + ".resume-retirement-intent.json", base + "persistent-checkpoints/" + id + ".resume-intent.json"},
		{plan, base + "persistent-checkpoints/" + id + ".resume-retirement-intent.json"},
		{receipt, plan},
		{ownership, receipt},
		{"fleet/" + id + ".json", "fleet/" + f.q.Owners[0].OwnerOperationID + ".json"},
	} {
		if !inventoryHasEdge(g, "command_parent", edge[0], edge[1]) {
			t.Fatal("missing typed edge", edge)
		}
	}
	for _, n := range g.Nodes {
		if strings.Contains(n.Path, "persistent-disks/"+id) {
			t.Fatal("retired attempt runtime storage registered", n.Path)
		}
	}
}

func TestRebootInventoryAcceptsRetiredResumeWithoutStagedCopy(t *testing.T) {
	f := newRetiredResumeInventory(t, true, false)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("empty retirement refused", e)
	}
	if len(inventoryNodes(g, "quarantine")) != 0 || f.retired.RetainedDiskMiB != 0 {
		t.Fatal("empty retirement registered a copy")
	}
	// An empty plan cannot carry a quarantined tree.
	stray := filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id())
	if e = os.Mkdir(stray, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectRecoveryInventory(context.Background(), f.q); !isInventoryRefusal(e) {
		t.Fatal("unplanned quarantine accepted", e)
	}
}

func TestRebootInventoryAcceptsDisposedRetiredResume(t *testing.T) {
	f := newRetiredResumeInventory(t, false, true)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("disposed retirement refused", e)
	}
	if len(inventoryNodes(g, "quarantine")) != 0 {
		t.Fatal("disposed copy still registered")
	}
	base := "fleet/" + f.q.Owners[0].OwnerOperationID + "/"
	id := f.id()
	intent := base + "checkpoint-resume-disposals/" + id + ".json"
	if !inventoryHasEdge(g, "command_parent", intent, base+"persistent-checkpoints/"+id+".resume-retired.json") || !inventoryHasEdge(g, "command_parent", base+"persistent-checkpoints/"+id+".resume-disposed.json", intent) {
		t.Fatal("disposal not linked to its retirement")
	}
}

func isInventoryRefusal(e error) bool {
	var refusal *RecoveryInventoryRefusal
	return errors.As(e, &refusal) && errors.Is(e, ErrRecoveryRequired)
}

func rewriteInventoryJSON(t *testing.T, name string, out any, change func()) {
	t.Helper()
	raw, e := os.ReadFile(name)
	if e != nil || json.Unmarshal(raw, out) != nil {
		t.Fatal("decode", name, e)
	}
	change()
	raw, e = json.Marshal(out)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
}

// TestRebootInventoryRefusesTamperedResumeRetirement mutates one fact of an
// executor-written retirement at a time. Each must fail closed.
func TestRebootInventoryRefusesTamperedResumeRetirement(t *testing.T) {
	cases := map[string]func(t *testing.T, f retiredResumeInventory){
		"receipt-missing": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-retired.json"))
		},
		"receipt-retained-size": func(t *testing.T, f retiredResumeInventory) {
			var r CheckpointResumeRetirementResult
			rewriteInventoryJSON(t, filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-retired.json"), &r, func() { r.RetainedDiskMiB++ })
		},
		"intent-missing": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-retirement-intent.json"))
		},
		"intent-substituted": func(t *testing.T, f retiredResumeInventory) {
			var c CheckpointResumeRetirementCommand
			rewriteInventoryJSON(t, filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-retirement-intent.json"), &c, func() { c.OperationID = strings.Repeat("2", 32) })
		},
		"plan-missing": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "checkpoint-resume-retirements", f.id()+".json"))
		},
		"plan-object": func(t *testing.T, f retiredResumeInventory) {
			var p resumeRetirementPlan
			rewriteInventoryJSON(t, filepath.Join(f.base(), "checkpoint-resume-retirements", f.id()+".json"), &p, func() { p.Objects[len(p.Objects)-1].MtimeNS++ })
		},
		"plan-staging-leftover": func(t *testing.T, f retiredResumeInventory) {
			os.WriteFile(filepath.Join(f.base(), "checkpoint-resume-retirements", ".publish-x.json.tmp"), []byte("{}"), 0600)
		},
		"quarantine-content": func(t *testing.T, f retiredResumeInventory) {
			os.WriteFile(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "partial-memory.bin"), []byte("RETAIN EXACTLY"), 0600)
		},
		"quarantine-replaced-inode": func(t *testing.T, f retiredResumeInventory) {
			name := filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "partial-memory.bin")
			raw, _ := os.ReadFile(name)
			os.Remove(name)
			os.WriteFile(name, raw, 0600)
			os.Chown(name, 65536, 65536)
		},
		"quarantine-owner": func(t *testing.T, f retiredResumeInventory) {
			os.Chown(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "partial-memory.bin"), 0, 0)
		},
		"quarantine-missing-file": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "jails", "clone.ext4"))
		},
		"quarantine-missing-empty-directory": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "jails", "empty"))
		},
		"quarantine-extra-file": func(t *testing.T, f retiredResumeInventory) {
			os.WriteFile(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "jails", "empty", "extra"), []byte("x"), 0600)
		},
		"quarantine-extra-directory": func(t *testing.T, f retiredResumeInventory) {
			os.Mkdir(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id(), "extra"), 0700)
		},
		"quarantine-foreign-tree": func(t *testing.T, f retiredResumeInventory) {
			other := filepath.Join(f.base(), "checkpoint-resume-quarantine", strings.Repeat("9", 32))
			os.Mkdir(other, 0700)
			os.WriteFile(filepath.Join(other, "untouched"), []byte("other allocation"), 0600)
		},
		"quarantine-moved-back": func(t *testing.T, f retiredResumeInventory) {
			os.Rename(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id()), filepath.Join(f.base(), "persistent-disks", f.id()))
		},
		"family-directory-mode": func(t *testing.T, f retiredResumeInventory) {
			os.Chmod(filepath.Join(f.base(), "checkpoint-resume-quarantine"), 0755)
		},
		"launch-record": func(t *testing.T, f retiredResumeInventory) {
			raw, _ := os.ReadFile(filepath.Join(f.base(), "persistent-ownership", f.q.Owners[0].OwnerOperationID+".prepared.json"))
			os.WriteFile(filepath.Join(f.base(), "persistent-ownership", f.id()+".prepared.json"), raw, 0600)
		},
		"started-record": func(t *testing.T, f retiredResumeInventory) {
			// A well-formed start of the retired alias: it decodes and binds to
			// the alias route, so only the never-launched rule refuses it.
			var status PersistentStatus
			raw, _ := os.ReadFile(filepath.Join(f.base(), "persistent", f.q.Owners[0].OwnerOperationID+".started.json"))
			json.Unmarshal(raw, &status)
			status.OperationID = f.id()
			status.CommandSHA256 = f.retired.Command.Resume.SHA256()
			inventoryJSON(t, f.base(), "persistent/"+f.id()+".started.json", status)
			var intent PersistentStatus
			raw, _ = os.ReadFile(filepath.Join(f.base(), "persistent", f.q.Owners[0].OwnerOperationID+".intent.json"))
			json.Unmarshal(raw, &intent)
			intent.OperationID = status.OperationID
			intent.CommandSHA256 = status.CommandSHA256
			inventoryJSON(t, f.base(), "persistent/"+f.id()+".intent.json", intent)
		},
		"resumed-record": func(t *testing.T, f retiredResumeInventory) {
			raw, _ := os.ReadFile(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-intent.json"))
			os.WriteFile(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resumed.json"), raw, 0600)
		},
		"route-missing": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"))
		},
		"route-restore-manifest": func(t *testing.T, f retiredResumeInventory) {
			var r fleetEntry
			rewriteInventoryJSON(t, filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"), &r, func() { r.RestoreManifestSHA256 = f.retired.Command.Resume.ManifestSHA256 })
		},
		"ownership-rolled-back": func(t *testing.T, f retiredResumeInventory) {
			name := filepath.Join(f.base(), "checkpoint-artifacts", f.retired.Command.Resume.Manifest.CheckpointID+".ownership.json")
			raw, _ := json.Marshal(f.retired.Command.ExpectedOwnership)
			os.WriteFile(name, append(raw, '\n'), 0600)
		},
		"ownership-attempt-substituted": func(t *testing.T, f retiredResumeInventory) {
			var o checkpoint.Ownership
			rewriteInventoryJSON(t, filepath.Join(f.base(), "checkpoint-artifacts", f.retired.Command.Resume.Manifest.CheckpointID+".ownership.json"), &o, func() { o.RetiredAttempts[0].RetainedDiskMiB++ })
		},
		"orphan-disposal-intent": func(t *testing.T, f retiredResumeInventory) {
			os.Mkdir(filepath.Join(f.base(), "checkpoint-resume-disposals"), 0700)
			inventoryJSON(t, f.base(), "checkpoint-resume-disposals/"+f.id()+".json", resumeDisposalIntent{Version: 1, QuarantineSHA256: f.retired.QuarantineSHA256})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRetiredResumeInventory(t, false, false)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			mutate(t, f)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			if !isInventoryRefusal(e) {
				t.Fatal("tampered retirement not refused", e)
			}
			t.Log(e)
		})
	}
}

func TestRebootInventoryRefusesTamperedResumeDisposal(t *testing.T) {
	cases := map[string]func(t *testing.T, f retiredResumeInventory){
		"receipt-missing": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-disposed.json"))
		},
		"receipt-operation": func(t *testing.T, f retiredResumeInventory) {
			var r CheckpointResumeDisposalResult
			rewriteInventoryJSON(t, filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-disposed.json"), &r, func() { r.Command.OperationID = strings.Repeat("6", 32) })
		},
		"intent-missing": func(t *testing.T, f retiredResumeInventory) {
			os.Remove(filepath.Join(f.base(), "checkpoint-resume-disposals", f.id()+".json"))
		},
		"intent-quarantine-digest": func(t *testing.T, f retiredResumeInventory) {
			var i resumeDisposalIntent
			rewriteInventoryJSON(t, filepath.Join(f.base(), "checkpoint-resume-disposals", f.id()+".json"), &i, func() { i.QuarantineSHA256 = strings.Repeat("0", 64) })
		},
		"quarantine-reappears": func(t *testing.T, f retiredResumeInventory) {
			dir := filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id())
			os.Mkdir(dir, 0700)
			os.WriteFile(filepath.Join(dir, "partial-memory.bin"), []byte("retain exactly"), 0600)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRetiredResumeInventory(t, false, true)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			mutate(t, f)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			if !isInventoryRefusal(e) {
				t.Fatal("tampered disposal not refused", e)
			}
			t.Log(e)
		})
	}
}

// TestRebootInventoryRefusesUnboundResumeRetirementDirectories pins that an
// empty retirement, quarantine or disposal family directory without a
// completed receipt is refused, never silently omitted.
func TestRebootInventoryRefusesUnboundResumeRetirementDirectories(t *testing.T) {
	for _, family := range []string{"checkpoint-resume-retirements", "checkpoint-resume-quarantine", "checkpoint-resume-disposals"} {
		t.Run(family, func(t *testing.T) {
			q, _, _, _ := inventoryWarmFixture(t)
			dir := filepath.Join(q.FleetProfile.Workspace, "fleet", q.Owners[0].OwnerOperationID, family)
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			if _, e := InspectRecoveryInventory(context.Background(), q); !isInventoryRefusal(e) {
				t.Fatal("unbound family directory accepted", e)
			}
		})
	}
}

// TestRebootCollectionRemovesRetiredResumeQuarantine registers a root whose
// selected machine holds a retained never-launched copy, retires it and runs
// typed storage collection: the quarantined copy is collected with the rest of
// the owner's registered storage, and the unrelated peer is untouched.
func TestRebootCollectionRemovesRetiredResumeQuarantine(t *testing.T) {
	f := newRetiredResumeInventory(t, false, false)
	f.add(collectionPeer, collectionPeer, 65537)
	f.q.Owners = append(f.q.Owners, RecoveryOwnerClaim{collectionPeer, strings.Repeat("1", 32), strings.Repeat("2", 32)})
	if f.q.Owners[0].OwnerOperationID != collectionOwner || f.q.Owners[0].ProjectID != strings.Repeat("d", 32) || f.q.Owners[0].MachineID != strings.Repeat("e", 32) {
		t.Fatal("fixture owner differs from the collection selection")
	}
	m := f.retired.Command.Resume.Manifest
	holds := RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{{ResumeOperationID: f.id(), CheckpointID: m.CheckpointID, DiskMiB: m.Resources.MemoryMiB + m.Resources.DiskMiB + 64}}}
	collection := rebootCollectionFixtureFor(t, f.q, holds)
	if len(collection.Execution.Command.SelectedOperationIDs) != 2 {
		t.Fatal("retired alias route not selected", collection.Execution.Command.SelectedOperationIDs)
	}
	quarantined := 0
	for _, n := range collection.Execution.Graph.Nodes {
		if n.Kind == "quarantine" {
			quarantined++
		}
	}
	if quarantined != 2 {
		t.Fatal("quarantined copy not in the registered graph", quarantined)
	}
	result, e := collection.run(nil)
	if e != nil {
		t.Fatal("collect", e)
	}
	collection.assertCollected(t, result)
	for _, name := range []string{"fleet/" + f.id() + ".json"} {
		if _, e := os.Lstat(filepath.Join(collection.root(), name)); !os.IsNotExist(e) {
			t.Fatal("retired alias route remains", e)
		}
	}
}

// launchRetry claims and launches the exact retry the retired history permits
// (version 2, naming the full retired chain) with real store transitions.
func (f retiredResumeInventory) launchRetry(t *testing.T) ResumeCommand {
	t.Helper()
	return f.launchAfterRetirement(t, 2, true, nil)
}

// launchAfterRetirement launches a resume of the retired checkpoint. version 2
// is the retry the history permits; version 1 is a stale first-attempt command.
// Without claim the store ownership stays resume_retryable with no claimant,
// so the launched attempt is not the checkpoint's consumer.
// forge, when set, changes the command before anything binds to it, so every
// record agrees with the forged command.
func (f retiredResumeInventory) launchAfterRetirement(t *testing.T, version int, claim bool, forge func(*ResumeCommand)) ResumeCommand {
	t.Helper()
	ctx := context.Background()
	root := f.q.FleetProfile.Workspace
	owner := f.q.Owners[0].OwnerOperationID
	base := "fleet/" + owner + "/"
	m := f.retired.Command.Resume.Manifest
	store, e := openTestOwnedCheckpointStore(filepath.Join(f.base(), "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	ownership, e := store.Ownership(ctx, m.CheckpointID, m.SHA256())
	if e != nil || ownership.Phase != "resume_retryable" || len(ownership.RetiredAttempts) != 1 {
		t.Fatal("retired ownership", e)
	}
	retry := f.retired.Command.Resume
	retry.Identity.OperationID = strings.Repeat("5", 32)
	retry.Identity.AssignmentID = strings.Repeat("6", 32)
	if version == 2 {
		retry.Version = 2
		retry.RetryOwnership = &ownership
		retry.Identity.MachineGeneration++
		retry.Identity.PreviousRetirementSHA256 = ownership.RetiredAttempts[0].SHA256()
	}
	retry.IssuedAt = f.retired.CompletedAt.Add(time.Second)
	if forge != nil {
		forge(&retry)
	}
	if !retry.Valid() {
		t.Fatal("invalid retry fixture")
	}
	id := retry.Identity.OperationID
	prepared := f.add(owner, id, 65536)
	var sourceRoute fleetEntry
	raw, e := os.ReadFile(filepath.Join(root, "fleet", owner+".json"))
	if e != nil || decode(raw, &sourceRoute) != nil {
		t.Fatal("source route")
	}
	inventoryJSON(t, root, "fleet/"+id+".json", warmResumeRoute(sourceRoute, retry))
	os.Remove(filepath.Join(root, base, "persistent", id+".intent.json"))
	os.Remove(filepath.Join(root, base, "persistent", id+".started.json"))
	prepared.CommandSHA256 = retry.SHA256()
	prepared.PreparedAtUTC = retry.IssuedAt
	inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", prepared)
	preparedHash, _ := prepared.SHA256()
	jail := filepath.Join(root, base, "persistent-disks", id, "jails/firecracker", id, "root")
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: id, PreparedSHA256: preparedHash, Process: ProcessIdentity{2000000103, 1003}, Executable: inventoryObject(t, filepath.Join(jail, "firecracker")), LaunchedAt: retry.IssuedAt.Add(time.Second)}
	inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launch)
	status := observationFixture()
	status.RuntimeProfile = &m.Resources
	status.RuntimeProfileSHA256 = m.Resources.SHA256()
	status.OperationID = id
	status.CommandSHA256 = retry.SHA256()
	status.ProfileSHA256 = retry.ProfileSHA256
	status.StartedAt = launch.LaunchedAt
	status.Evidence.RuntimeUID = 65536
	runtime := checkpointRuntimeFixture(id, retry.SHA256(), f.q.OldGeneration.BootID)
	runtime.PID = launch.Process.PID
	runtime.StartTicks = launch.Process.StartTicks
	runtime.CgroupDevice = prepared.Cgroup.Device
	runtime.CgroupInode = prepared.Cgroup.Inode
	resumed := ResumeResult{Version: 1, Command: retry, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if !resumed.ValidFor(retry) {
		t.Fatal("invalid retry result")
	}
	if claim {
		if _, fresh, e := store.ClaimResume(ctx, m.CheckpointID, m.SHA256(), retry.ResumeIdentity(), m.Compatibility); e != nil || !fresh {
			t.Fatal("claim retry", e)
		}
		if _, e = store.RecordResumeRunning(ctx, m.CheckpointID, m.SHA256(), retry.ResumeIdentity(), runtime); e != nil {
			t.Fatal("retry running", e)
		}
	}
	inventoryJSON(t, root, base+"persistent-checkpoints/"+id+".resume-intent.json", retry)
	inventoryJSON(t, root, base+"persistent-checkpoints/"+id+".resumed.json", resumed)
	f.payload(base+"persistent-disks/"+id+"/jails/firecracker/"+id+"/root/checkpoint-memory.bin", m.Artifacts.Memory.Bytes, 0444)
	f.payload(base+"persistent-disks/"+id+"/jails/firecracker/"+id+"/root/checkpoint-state.bin", m.Artifacts.State.Bytes, 0444)
	return retry
}

// TestRebootInventoryAcceptsLaunchedRetryAfterRetirement covers the common
// live state: an attempt was retired (its copy still quarantined or already
// disposed) and the exact version 2 retry is running.
func TestRebootInventoryAcceptsLaunchedRetryAfterRetirement(t *testing.T) {
	for _, dispose := range []bool{false, true} {
		t.Run(map[bool]string{false: "quarantined", true: "disposed"}[dispose], func(t *testing.T) {
			f := newRetiredResumeInventory(t, false, dispose)
			retry := f.launchRetry(t)
			g, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil {
				t.Fatal("retry after retirement refused", e)
			}
			base := "fleet/" + f.q.Owners[0].OwnerOperationID + "/"
			if !inventoryHasEdge(g, "manifest_parent", base+"persistent-checkpoints/"+retry.Identity.OperationID+".resume-intent.json", base+"checkpoint-artifacts/"+retry.Manifest.CheckpointID+"/manifest.json") {
				t.Fatal("retry not linked to its checkpoint")
			}
		})
	}
}

func TestRebootInventoryRefusesRetryWithoutExactRetiredHistory(t *testing.T) {
	cases := map[string]func(t *testing.T, f retiredResumeInventory, retry ResumeCommand){
		"retired-receipt-missing": func(t *testing.T, f retiredResumeInventory, _ ResumeCommand) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-retired.json"))
		},
		"retired-intent-missing": func(t *testing.T, f retiredResumeInventory, _ ResumeCommand) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".resume-intent.json"))
		},
		"retired-quarantine-missing": func(t *testing.T, f retiredResumeInventory, _ ResumeCommand) {
			os.RemoveAll(filepath.Join(f.base(), "checkpoint-resume-quarantine", f.id()))
		},
		"retry-intent-removed": func(t *testing.T, f retiredResumeInventory, retry ResumeCommand) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", retry.Identity.OperationID+".resume-intent.json"))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRetiredResumeInventory(t, false, false)
			retry := f.launchRetry(t)
			mutate(t, f, retry)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			if !isInventoryRefusal(e) {
				t.Fatal("retry history tamper not refused", e)
			}
			t.Log(e)
		})
	}
}

// TestRebootInventoryRefusesLaunchedResumeOutsideRetryOwnership pins the
// claimant rule for a retryable ownership: a launched attempt that the
// checkpoint ownership does not name is not its consumer. Only the history
// completeness check sees it, because the ownership has no current resume.
func TestRebootInventoryRefusesLaunchedResumeOutsideRetryOwnership(t *testing.T) {
	for _, c := range []struct {
		name    string
		version int
		reason  string
	}{{"stale-first-attempt", 1, "resume superseded by retry history"}, {"unclaimed-retry", 2, "unbound retry resume"}} {
		t.Run(c.name, func(t *testing.T) {
			f := newRetiredResumeInventory(t, false, false)
			f.launchAfterRetirement(t, c.version, false, nil)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || refusal.Reason != c.reason {
				t.Fatalf("launched resume outside the retry ownership: %#v %v", refusal, e)
			}
		})
	}
}

// TestRebootInventoryRefusesRetryWithSubstitutedRetryOwnership pins that a
// launched retry is bound to the checkpoint's whole retryable ownership, as
// the resume executor requires, not only to its retired attempt list. The
// forged retry names the same history but another valid source exit.
func TestRebootInventoryRefusesRetryWithSubstitutedRetryOwnership(t *testing.T) {
	f := newRetiredResumeInventory(t, false, false)
	f.launchAfterRetirement(t, 2, true, func(c *ResumeCommand) {
		forged := *c.RetryOwnership
		exit := *forged.SourceExit
		exit.ReceiptSHA256 = strings.Repeat("9", 64)
		forged.SourceExit = &exit
		c.RetryOwnership = &forged
		if !c.Valid() {
			t.Fatal("forged retry must stay a valid command")
		}
	})
	_, e := InspectRecoveryInventory(context.Background(), f.q)
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || refusal.Reason != "retry claimant history" {
		t.Fatalf("substituted retry ownership accepted: %#v %v", refusal, e)
	}
}

// retiredResumeInventoryAfterRefusal is a retired attempt whose first,
// mistyped retirement command was durably refused by the real preparation
// before the corrected command retired it (CKP-103).
func retiredResumeInventoryAfterRefusal(t *testing.T) (retiredResumeInventory, CheckpointResumeRetirementCommand) {
	t.Helper()
	var bad CheckpointResumeRetirementCommand
	f := newRetiredResumeInventoryHooked(t, nil, false, false, func(fleet *PersistentFleet, c CheckpointResumeRetirementCommand) {
		bad = refusedCommand(t, c, ResumeRetirementRefusedPolicy)
		var refused *CheckpointResumeRetirementRefusedError
		if _, _, e := refusalPrepare(fleet, bad, 2*time.Minute, nil); !errors.As(e, &refused) {
			t.Fatal("refusal fixture", e)
		}
	})
	return f, bad
}

func TestRebootInventoryAcceptsRetirementRefusalTombstone(t *testing.T) {
	f, bad := retiredResumeInventoryAfterRefusal(t)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("refusal tombstone refused", e)
	}
	base := "fleet/" + f.q.Owners[0].OwnerOperationID + "/"
	name := base + resumeRetirementRefusalFamily + "/" + bad.OperationID + ".json"
	found := false
	for _, n := range inventoryNodes(g, "result") {
		found = found || n.Path == name
	}
	if !found || !inventoryHasEdge(g, "command_parent", name, base+"persistent-checkpoints/"+f.id()+".resume-intent.json") {
		t.Fatal("refusal not registered and bound to its claimed resume")
	}
}

func TestRebootInventoryRefusesTamperedRetirementRefusal(t *testing.T) {
	cases := map[string]func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand){
		"renamed": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			dir := filepath.Join(f.base(), resumeRetirementRefusalFamily)
			if e := os.Rename(filepath.Join(dir, bad.OperationID+".json"), filepath.Join(dir, strings.Repeat("6", 32)+".json")); e != nil {
				t.Fatal(e)
			}
		},
		"unnamed": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			if e := os.WriteFile(filepath.Join(f.base(), resumeRetirementRefusalFamily, "extra"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
		},
		"subdirectory": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			if e := os.Mkdir(filepath.Join(f.base(), resumeRetirementRefusalFamily, strings.Repeat("6", 32)), 0700); e != nil {
				t.Fatal(e)
			}
		},
		"directory-mode": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			if e := os.Chmod(filepath.Join(f.base(), resumeRetirementRefusalFamily), 0750); e != nil {
				t.Fatal(e)
			}
		},
		"untyped-reason": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			var r CheckpointResumeRetirementRefusal
			rewriteInventoryJSON(t, filepath.Join(f.base(), resumeRetirementRefusalFamily, bad.OperationID+".json"), &r, func() { r.Reason = "timeout" })
		},
		"foreign-attempt": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			var r CheckpointResumeRetirementRefusal
			rewriteInventoryJSON(t, filepath.Join(f.base(), resumeRetirementRefusalFamily, bad.OperationID+".json"), &r, func() {
				r.Command.Resume.IssuedAt = r.Command.Resume.IssuedAt.Add(-time.Second)
			})
		},
		"refused-command-retired": func(t *testing.T, f retiredResumeInventory, bad CheckpointResumeRetirementCommand) {
			// A refusal naming the command whose intent the executor wrote.
			var r CheckpointResumeRetirementRefusal
			rewriteInventoryJSON(t, filepath.Join(f.base(), resumeRetirementRefusalFamily, bad.OperationID+".json"), &r, func() {
				r.Command = f.retired.Command
			})
			dir := filepath.Join(f.base(), resumeRetirementRefusalFamily)
			if e := os.Rename(filepath.Join(dir, bad.OperationID+".json"), filepath.Join(dir, f.retired.Command.OperationID+".json")); e != nil {
				t.Fatal(e)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, bad := retiredResumeInventoryAfterRefusal(t)
			mutate(t, f, bad)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); !isInventoryRefusal(e) {
				t.Fatal("tampered refusal accepted", e)
			}
		})
	}
}
