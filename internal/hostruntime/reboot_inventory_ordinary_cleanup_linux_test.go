//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

const ordinaryCleanupFixtureID = "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f"
const ordinaryCleanupRepairID = "2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e"

// sizeOrdinaryCleanupOwner gives the original owner's retained disks the
// failed copy's sizes, as an ordinary cleanup requires (its amounts bind the
// original root and data sizes to the recovered preparation), and rewrites its
// preparation and launch records to match, the launch carrying the fixture's
// source exit PID.
func sizeOrdinaryCleanupOwner(t *testing.T, root, base, owner string, rootBytes, dataBytes int64) {
	t.Helper()
	workspace := filepath.Join(root, base)
	var prepared PersistentOwnership
	var launched LaunchedOwnership
	for name, out := range map[string]any{"persistent-ownership/" + owner + ".prepared.json": &prepared, "persistent-ownership/" + owner + ".launched.json": &launched} {
		raw, e := os.ReadFile(filepath.Join(workspace, name))
		if e != nil || json.Unmarshal(raw, out) != nil {
			t.Fatal("owner record", name, e)
		}
	}
	jail := filepath.Join(workspace, "persistent-disks", owner, "jails/firecracker", owner, "root")
	if e := os.Truncate(filepath.Join(jail, "root.ext4"), rootBytes); e != nil {
		t.Fatal(e)
	}
	if e := os.Truncate(filepath.Join(jail, "data.ext4"), dataBytes); e != nil {
		t.Fatal(e)
	}
	prepared.RootSize, prepared.DataSize = rootBytes, dataBytes
	hash, e := prepared.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	launched.PreparedSHA256 = hash
	// The recorded source exit names this launch's process.
	launched.Process.PID = inventoryFixtureSourcePID
	inventoryJSON(t, root, base+"persistent-ownership/"+owner+".prepared.json", prepared)
	inventoryJSON(t, root, base+"persistent-ownership/"+owner+".launched.json", launched)
}

// ordinaryCleanedInventory is a real protected root whose single owner went
// through a launched ordinary resume, its terminal recovery, failed-copy
// disposal and the production ordinary source cleanup executor
// (PrepareOrdinaryResumeCleanup, ExecuteOrdinaryResumeCleanup and
// LookupOrdinaryResumeCleanup), which removed the original runtime and the
// checkpoint payload and collected the checkpoint through the store.
type ordinaryCleanedInventory struct {
	ordinaryResumeInventory
	command OrdinaryResumeCleanupCommand
	result  OrdinaryResumeCleanupResult
}

type ordinaryCleanupOptions struct {
	repaired  bool   // recovery produced by a repair generation
	interrupt string // stop the first cleanup execution at this boundary, then repair
	pending   bool   // with interrupt: stop there, without a repair
}

func (f ordinaryCleanedInventory) fleet() *PersistentFleet {
	q := f.q
	return &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(q.FleetProfile.Workspace, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
}
func (f ordinaryCleanedInventory) family() string {
	return filepath.Join(f.base(), OrdinaryResumeCleanupFamily)
}
func (f ordinaryCleanedInventory) record(name string) string {
	return filepath.Join(f.family(), name)
}
func (f ordinaryCleanedInventory) checkpointID() string {
	return f.terminal.Command.Resume.Manifest.CheckpointID
}
func (f ordinaryCleanedInventory) store(suffix string) string {
	return filepath.Join(f.base(), "checkpoint-artifacts", f.checkpointID()+suffix)
}
func (f ordinaryCleanedInventory) binding(t *testing.T) RebootCleanedOwnerBinding {
	t.Helper()
	raw, e := os.ReadFile(f.record(f.command.OperationID + ".completed.json"))
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	return RebootCleanedOwnerBinding{OwnerOperationID: f.q.Owners[0].OwnerOperationID, CleanupOperationID: f.command.OperationID, ResultSHA256: f.result.SHA256(), RecordSHA256: hex.EncodeToString(sum[:])}
}

func newOrdinaryCleanedInventory(t *testing.T, o ordinaryCleanupOptions) ordinaryCleanedInventory {
	t.Helper()
	f := ordinaryCleanedInventory{ordinaryResumeInventory: newOrdinaryResumeInventory(t, ordinaryInventoryOptions{repaired: o.repaired, dispose: true, cleanable: true})}
	resume := f.terminal.Command.Resume
	var suspended SuspendResult
	raw, e := os.ReadFile(filepath.Join(f.base(), "persistent-checkpoints", resume.Manifest.Source.SuspendOperationID+".suspended.json"))
	if e != nil || decode(raw, &suspended) != nil {
		t.Fatal("suspend record", e)
	}
	entry, e := OrdinaryResumeCleanupChainEntryFor(suspended, resume, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	source := resume.Manifest.Source
	f.command = OrdinaryResumeCleanupCommand{Version: 1, OperationID: ordinaryCleanupFixtureID, Disposal: *f.disposed, HelperSHA256: f.disposed.Command.HelperSHA256, IssuedAt: time.Now().UTC(), StartOperationID: source.StartOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: resume.Manifest.CheckpointID, ManifestSHA256: resume.ManifestSHA256}}, ChainSHA256: OrdinaryResumeCleanupChainSHA256([]OrdinaryResumeCleanupChainEntry{entry})}
	if !f.command.Valid() {
		t.Fatal("invalid cleanup command fixture")
	}
	prepare := func(fleet *PersistentFleet, repair OrdinaryResumeCleanupRepair) OrdinaryResumeCleanupExecution {
		t.Helper()
		now := time.Now().UTC()
		p, e := fleet.PrepareOrdinaryResumeCleanup(context.Background(), OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: f.command, Repair: repair, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
		if e != nil {
			t.Fatal("cleanup prepare", e)
		}
		return OrdinaryResumeCleanupExecution{Command: f.command, Preparation: p}
	}
	fleet := f.fleet()
	execution := prepare(fleet, OrdinaryResumeCleanupRepair{})
	if o.interrupt != "" {
		reached := false
		if _, e = fleet.executeOrdinaryResumeCleanup(context.Background(), execution, func(stage string) error {
			if strings.HasPrefix(stage, o.interrupt) {
				reached = true
				return ErrRecoveryRequired
			}
			return nil
		}); e == nil || !reached {
			t.Fatal("cleanup interruption not reached", o.interrupt, e)
		}
		if o.pending {
			return f
		}
		fleet = f.fleet()
		execution = prepare(fleet, OrdinaryResumeCleanupRepair{Generation: 1, OperationID: ordinaryCleanupRepairID, PriorExecutionSHA256: execution.SHA256()})
	}
	if f.result, e = fleet.ExecuteOrdinaryResumeCleanup(context.Background(), execution); e != nil {
		t.Fatal("cleanup execute", e)
	}
	if replay, found, e := f.fleet().LookupOrdinaryResumeCleanup(context.Background(), f.command); e != nil || !found || replay.SHA256() != f.result.SHA256() {
		t.Fatal("cleanup lookup", found, e)
	}
	return f
}

func TestRebootInventoryAcceptsOrdinaryCleanedOwner(t *testing.T) {
	for name, o := range map[string]ordinaryCleanupOptions{"initial": {}, "repaired": {repaired: true, interrupt: "plan_published"}} {
		t.Run(name, func(t *testing.T) {
			f := newOrdinaryCleanedInventory(t, o)
			g, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil {
				t.Fatal("cleaned owner refused", e)
			}
			again, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil || again.SHA256() != g.SHA256() {
				t.Fatal("read-only replay differs", e)
			}
			base, cp, op := f.rel(), f.checkpointID(), f.command.OperationID
			owner := f.q.Owners[0].OwnerOperationID
			for _, n := range g.Nodes {
				if strings.Contains(n.Path, "/persistent-disks/") || strings.Contains(n.Path, "/checkpoint-captures/") || strings.HasPrefix(n.Path, base+"checkpoint-artifacts/"+cp+"/") {
					t.Fatal("removed object still registered", n.Path)
				}
			}
			// The control plane binds this exact node to its accepted record.
			if !RebootCleanedOwnerBound(g, f.binding(t)) {
				t.Fatal("cleanup receipt not registered as the bound owner record")
			}
			wrong := f.binding(t)
			wrong.RecordSHA256 = strings.Repeat("0", 64)
			if RebootCleanedOwnerBound(g, wrong) {
				t.Fatal("cleanup receipt bound under another digest")
			}
			family := base + OrdinaryResumeCleanupFamily + "/"
			completed := family + op + ".completed.json"
			collected := base + "checkpoint-artifacts/" + cp + ".ordinary-collected.json"
			last := family + ordinaryCleanupExecutionName(op, f.result.Preparation.Repair.Generation)
			for _, edge := range [][3]string{
				{"command_parent", completed, family + op + ".plan.json"},
				{"command_parent", completed, last},
				{"command_parent", completed, collected},
				{"command_parent", collected, base + "checkpoint-artifacts/" + cp + ".ordinary-collection-intent.json"},
				{"command_parent", family + ordinaryCleanupExecutionName(op, 0), base + "persistent-checkpoints/" + f.id() + ".ordinary-disposed.json"},
				{"command_parent", base + "checkpoint-artifacts/" + cp + ".ownership.json", base + "persistent-checkpoints/" + f.id() + ".ordinary-terminal.json"},
				{"manifest_parent", base + "persistent-checkpoints/" + f.id() + ".resume-intent.json", collected},
				{"manifest_parent", collected, base + "persistent-checkpoints/" + f.terminal.Command.Resume.Manifest.Source.SuspendOperationID + ".suspended.json"},
			} {
				if !inventoryHasEdge(g, edge[0], edge[1], edge[2]) {
					t.Fatal("missing typed edge", edge)
				}
			}
			if o.interrupt != "" && !inventoryHasEdge(g, "command_parent", last, family+ordinaryCleanupExecutionName(op, 0)) {
				t.Fatal("cleanup repair not linked to its prior execution")
			}
			shards, manifests := 0, 0
			for _, n := range g.Nodes {
				if strings.HasPrefix(n.Path, family) && n.OwnerOperationID == owner {
					shards++
				}
				if n.Path == collected && n.Kind == "collection" && n.Manifest != nil && n.Manifest.SHA256() == f.terminal.Command.Resume.ManifestSHA256 {
					manifests++
				}
			}
			// receipt, plan, 3 shards and one or two execution records.
			if want := 5 + f.result.Preparation.Repair.Generation + 1; shards != want || manifests != 1 {
				t.Fatal("cleanup history not fully registered", shards, want, manifests)
			}
		})
	}
}

// TestRebootInventoryRefusesPendingOrdinaryCleanup pins that an interrupted
// cleanup (no receipt) stays refused at every durable boundary: only an exact
// completed cleanup makes an owner a cleaned owner.
func TestRebootInventoryRefusesPendingOrdinaryCleanup(t *testing.T) {
	for _, boundary := range []string{"execution_intent_published", "plan_published", "checkpoint_collected_", "tree_removed_original_", "before_completion_time"} {
		t.Run(boundary, func(t *testing.T) {
			f := newOrdinaryCleanedInventory(t, ordinaryCleanupOptions{interrupt: boundary, pending: true})
			if _, e := InspectRecoveryInventory(context.Background(), f.q); ordinaryRefusal(e) == "" {
				t.Fatal("pending cleanup accepted", e)
			}
		})
	}
}

// forgeOrdinaryCleanup rewrites the cleanup history self-consistently after
// change: plan, shard digests, every execution record and the receipt are
// re-derived, so a refusal is about the binding to the retained history, not
// about a broken digest chain. (The control plane would also refuse it: the
// receipt digest no longer equals its accepted record.)
func forgeOrdinaryCleanup(t *testing.T, f ordinaryCleanedInventory, change func(*OrdinaryResumeCleanupCommand, *ordinaryCleanupPlan, map[string]*ordinaryCleanupShard)) {
	t.Helper()
	c := f.result.Command
	read := func(name string, out any) {
		t.Helper()
		raw, e := os.ReadFile(f.record(name))
		if e != nil || decode(raw, out) != nil {
			t.Fatal("forge read", name, e)
		}
	}
	var plan ordinaryCleanupPlan
	read(c.OperationID+".plan.json", &plan)
	shards := map[string]*ordinaryCleanupShard{}
	for _, ref := range plan.Shards {
		var shard ordinaryCleanupShard
		read(ordinaryCleanupShardName(c, ref.Kind, ref.ID), &shard)
		shards[ref.Kind+"/"+ref.ID] = &shard
	}
	change(&c, &plan, shards)
	plan.CommandSHA256, plan.ChainSHA256 = c.SHA256(), c.ChainSHA256
	for i, ref := range plan.Shards {
		shard := shards[ref.Kind+"/"+ref.ID]
		plan.Shards[i].SHA256 = ordinaryCleanupHash("agents-cloud/ordinary-cleanup-shard/v1", *shard)
		reforge(t, f.record(ordinaryCleanupShardName(c, ref.Kind, ref.ID)), *shard)
	}
	if !plan.validFor(c) {
		t.Fatal("forged plan invalid")
	}
	planHash := ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", plan)
	reforge(t, f.record(c.OperationID+".plan.json"), plan)
	var records []string
	names, e := os.ReadDir(f.family())
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range names {
		if strings.HasPrefix(entry.Name(), c.OperationID+".execution-") {
			records = append(records, entry.Name())
		}
	}
	sort.Strings(records)
	prior := ""
	var last OrdinaryResumeCleanupExecution
	for _, name := range records {
		var record ordinaryCleanupExecutionIntent
		read(name, &record)
		e := record.Execution
		e.Command = c
		e.Preparation.CommandSHA256, e.Preparation.PlanSHA256, e.Preparation.Amounts = c.SHA256(), planHash, plan.Amounts
		if !e.Preparation.Repair.IsZero() && !record.PriorExecutionAbsent {
			e.Preparation.Repair.PriorExecutionSHA256 = prior
		}
		if !e.Valid() {
			t.Fatal("forged execution invalid", name)
		}
		record.Execution = e
		reforge(t, f.record(name), record)
		prior, last = e.SHA256(), e
	}
	r := f.result
	r.Command, r.Preparation, r.ExecutionSHA256, r.PlanSHA256, r.ChainSHA256, r.Removed = c, last.Preparation, last.SHA256(), planHash, c.ChainSHA256, plan.Amounts
	if !last.AcceptsResult(r) || r.SHA256() == "" {
		t.Fatal("forged receipt invalid")
	}
	reforge(t, f.record(c.OperationID+".completed.json"), r)
}

type ordinaryCleanupTamper struct {
	reason string // expected refusal reason, "" for any typed refusal
	change func(t *testing.T, f ordinaryCleanedInventory)
}

func runOrdinaryCleanupTampers(t *testing.T, o ordinaryCleanupOptions, cases map[string]ordinaryCleanupTamper) {
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newOrdinaryCleanedInventory(t, o)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			tc.change(t, f)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			reason := ordinaryRefusal(e)
			if reason == "" || (tc.reason != "" && reason != tc.reason) {
				t.Fatalf("tampered cleanup history not refused as %q: %v", tc.reason, e)
			}
		})
	}
}

func writeFixtureFile(t *testing.T, name string, raw []byte) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(name), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
}

// TestRebootInventoryRefusesTamperedOrdinaryCleanup mutates one fact of a
// completed cleanup history per case: each record family (receipt, plan,
// shards, executions), the store collections it performed, the absence it
// proved, and self-consistent forgeries of the whole receipt chain.
func TestRebootInventoryRefusesTamperedOrdinaryCleanup(t *testing.T) {
	remove := func(name func(ordinaryCleanedInventory) string) func(*testing.T, ordinaryCleanedInventory) {
		return func(t *testing.T, f ordinaryCleanedInventory) {
			if e := os.Remove(name(f)); e != nil {
				t.Fatal(e)
			}
		}
	}
	op := func(f ordinaryCleanedInventory) string { return f.command.OperationID }
	runOrdinaryCleanupTampers(t, ordinaryCleanupOptions{}, map[string]ordinaryCleanupTamper{
		"receipt-missing": {"incomplete_ordinary_cleanup_history", remove(func(f ordinaryCleanedInventory) string { return f.record(op(f) + ".completed.json") })},
		"receipt-foreign-name": {"ordinary_cleanup_receipt_identity", func(t *testing.T, f ordinaryCleanedInventory) {
			if e := os.Rename(f.record(op(f)+".completed.json"), f.record(strings.Repeat("3d", 16)+".completed.json")); e != nil {
				t.Fatal(e)
			}
		}},
		"second-receipt": {"ordinary_cleanup_multiple", func(t *testing.T, f ordinaryCleanedInventory) {
			raw, _ := os.ReadFile(f.record(op(f) + ".completed.json"))
			// Sorted after the real receipt, so the real one binds first.
			writeFixtureFile(t, f.record("f"+op(f)[1:]+".completed.json"), raw)
		}},
		"plan-missing": {"", remove(func(f ordinaryCleanedInventory) string { return f.record(op(f) + ".plan.json") })},
		"plan-changed": {"ordinary_cleanup_plan_binding", func(t *testing.T, f ordinaryCleanedInventory) {
			var plan ordinaryCleanupPlan
			rewriteInventoryJSON(t, f.record(op(f)+".plan.json"), &plan, func() { plan.Amounts.CheckpointBytes++ })
		}},
		"shard-missing": {"", remove(func(f ordinaryCleanedInventory) string {
			return f.record(ordinaryCleanupShardName(f.command, "original", f.command.DiskOwnerOperationID))
		})},
		"shard-changed": {"ordinary_cleanup_shard_binding", func(t *testing.T, f ordinaryCleanedInventory) {
			var shard ordinaryCleanupShard
			rewriteInventoryJSON(t, f.record(ordinaryCleanupShardName(f.command, "original", f.command.DiskOwnerOperationID)), &shard, func() { shard.Objects = shard.Objects[1:] })
		}},
		"execution-missing": {"ordinary_cleanup_not_produced_by_latest_execution", remove(func(f ordinaryCleanedInventory) string { return f.record(ordinaryCleanupExecutionName(op(f), 0)) })},
		"execution-generation-renamed": {"ordinary_cleanup_execution_history", func(t *testing.T, f ordinaryCleanedInventory) {
			if e := os.Rename(f.record(ordinaryCleanupExecutionName(op(f), 0)), f.record(ordinaryCleanupExecutionName(op(f), 2))); e != nil {
				t.Fatal(e)
			}
		}},
		"execution-after-receipt": {"ordinary_cleanup_not_produced_by_latest_execution", func(t *testing.T, f ordinaryCleanedInventory) {
			// A valid next repair generation naming the producing execution.
			e := OrdinaryResumeCleanupExecution{Command: f.command, Preparation: f.result.Preparation}
			later := e
			later.Preparation.Repair = OrdinaryResumeCleanupRepair{Generation: 1, OperationID: ordinaryCleanupRepairID, PriorExecutionSHA256: e.SHA256()}
			later.Preparation.SessionID = strings.Repeat("4c", 16)
			if !later.Valid() {
				t.Fatal("later execution fixture")
			}
			reforge(t, f.record(ordinaryCleanupExecutionName(op(f), 1)), ordinaryCleanupExecutionIntent{Version: 1, Execution: later})
		}},
		"staging-leftover": {"incomplete_ordinary_cleanup_history", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, f.record(".publish-"+op(f)+".plan.json.tmp"), []byte("{}"))
		}},
		"foreign-record": {"incomplete_ordinary_cleanup_history", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, f.record(op(f)+".foreign.json"), []byte("{}"))
		}},
		"nested-directory": {"incomplete_ordinary_cleanup_history", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, f.record("nested/"+op(f)+".plan.json"), []byte("{}"))
		}},
		"family-mode": {"ordinary_cleanup_directory_owner", func(t *testing.T, f ordinaryCleanedInventory) {
			if e := os.Chmod(f.family(), 0750); e != nil {
				t.Fatal(e)
			}
		}},
		"cleanup-operation-alias": {"ordinary_cleanup_operation_alias", func(t *testing.T, f ordinaryCleanedInventory) {
			var route fleetEntry
			raw, _ := os.ReadFile(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"))
			if decode(raw, &route) != nil {
				t.Fatal("route")
			}
			route.OperationID = op(f)
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+op(f)+".json", route)
		}},
		"terminal-collection-receipt-missing": {"ordinary_cleanup_store_collection", remove(func(f ordinaryCleanedInventory) string { return f.store(".ordinary-collected.json") })},
		"terminal-collection-intent-missing":  {"ordinary_cleanup_store_collection", remove(func(f ordinaryCleanedInventory) string { return f.store(".ordinary-collection-intent.json") })},
		"terminal-collection-authority-substituted": {"ordinary_cleanup_store_collection", func(t *testing.T, f ordinaryCleanedInventory) {
			var r checkpoint.OrdinaryTerminalCollectionReceipt
			raw, _ := os.ReadFile(f.store(".ordinary-collected.json"))
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("receipt")
			}
			r.Authority.RecoverySHA256 = strings.Repeat("6", 64)
			out, _ := json.Marshal(r)
			writeFixtureFile(t, f.store(".ordinary-collected.json"), append(out, '\n'))
		}},
		"publication-stage-leftover": {"", func(t *testing.T, f ordinaryCleanedInventory) {
			recovery := f.command.Disposal.Command.Recovery
			a := checkpoint.OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: op(f), OwnershipSHA256: checkpoint.OwnershipSHA256(recovery.Command.ExpectedOwnership), RecoverySHA256: recovery.SHA256(), DisposalSHA256: f.command.Disposal.SHA256(), TerminalAt: f.command.Disposal.CompletedAt}
			stages := checkpoint.OrdinaryTerminalPublicationStages(f.checkpointID(), a)
			writeFixtureFile(t, filepath.Join(f.base(), "checkpoint-artifacts", stages[1]), []byte("{}"))
		}},
		"checkpoint-ownership-changed": {"", func(t *testing.T, f ordinaryCleanedInventory) {
			var o checkpoint.Ownership
			raw, _ := os.ReadFile(f.store(".ownership.json"))
			if json.Unmarshal(raw, &o) != nil {
				t.Fatal("ownership")
			}
			o.Revision++
			out, _ := json.Marshal(o)
			writeFixtureFile(t, f.store(".ownership.json"), append(out, '\n'))
		}},
		"provenance-missing": {"ordinary_cleanup_store_collection", remove(func(f ordinaryCleanedInventory) string { return f.store(".provenance.json") })},
		"payload-directory-reappears": {"ordinary_cleanup_shard_remains", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, filepath.Join(f.base(), "checkpoint-artifacts", f.checkpointID(), "manifest.json"), []byte("{}"))
		}},
		"original-runtime-reappears": {"ordinary_cleanup_shard_remains", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, filepath.Join(f.base(), "persistent-disks", f.command.DiskOwnerOperationID, "jailer"), []byte("x"))
		}},
		"capture-reappears": {"ordinary_cleanup_shard_remains", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, filepath.Join(f.base(), "checkpoint-captures", f.checkpointID(), checkpoint.RootFileName), []byte("x"))
		}},
		"foreign-runtime": {"ordinary_cleanup_parent_not_empty", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, filepath.Join(f.base(), "persistent-disks", strings.Repeat("3a", 16), "jailer"), []byte("x"))
		}},
		"parent-directory-mode": {"ordinary_cleanup_parent_directory", func(t *testing.T, f ordinaryCleanedInventory) {
			if e := os.Chmod(filepath.Join(f.base(), "persistent-disks"), 0750); e != nil {
				t.Fatal(e)
			}
		}},
		"quarantine-not-empty": {"", func(t *testing.T, f ordinaryCleanedInventory) {
			writeFixtureFile(t, filepath.Join(f.base(), ordinaryQuarantineFamily, "leftover"), []byte("x"))
		}},
		"forged-chain": {"ordinary_cleanup_chain", func(t *testing.T, f ordinaryCleanedInventory) {
			forgeOrdinaryCleanup(t, f, func(c *OrdinaryResumeCleanupCommand, _ *ordinaryCleanupPlan, _ map[string]*ordinaryCleanupShard) {
				c.ChainSHA256 = strings.Repeat("c", 64)
			})
		}},
		"forged-plan-amounts": {"ordinary_cleanup_plan_chain", func(t *testing.T, f ordinaryCleanedInventory) {
			forgeOrdinaryCleanup(t, f, func(_ *OrdinaryResumeCleanupCommand, plan *ordinaryCleanupPlan, _ map[string]*ordinaryCleanupShard) {
				plan.Amounts.CheckpointBytes++
			})
		}},
		"forged-plan-substitutes-original-disk": {"ordinary_cleanup_preserved_object", func(t *testing.T, f ordinaryCleanedInventory) {
			forgeOrdinaryCleanup(t, f, func(c *OrdinaryResumeCleanupCommand, _ *ordinaryCleanupPlan, shards map[string]*ordinaryCleanupShard) {
				shard := shards["original/"+c.DiskOwnerOperationID]
				disk := filepath.Join("jails", "firecracker", c.DiskOwnerOperationID, "root", "root.ext4")
				for i := range shard.Objects {
					if shard.Objects[i].Name == disk {
						shard.Objects[i].Inode += 1000
						return
					}
				}
				t.Fatal("original disk not planned")
			})
		}},
		"forged-plan-substitutes-checkpoint-payload": {"ordinary_cleanup_preserved_object", func(t *testing.T, f ordinaryCleanedInventory) {
			forgeOrdinaryCleanup(t, f, func(_ *OrdinaryResumeCleanupCommand, _ *ordinaryCleanupPlan, shards map[string]*ordinaryCleanupShard) {
				shard := shards["checkpoint/"+f.checkpointID()]
				for i := range shard.Objects {
					if shard.Objects[i].Name == "manifest.json" {
						shard.Objects[i].Inode += 1000
						return
					}
				}
				t.Fatal("checkpoint manifest not planned")
			})
		}},
	})
}

// TestRebootInventoryRefusesTamperedOrdinaryCleanupRepair covers the repaired
// execution history (generation 0 interrupted, generation 1 produced the
// receipt): every record must remain, in executor order.
func TestRebootInventoryRefusesTamperedOrdinaryCleanupRepair(t *testing.T) {
	op := func(f ordinaryCleanedInventory) string { return f.command.OperationID }
	runOrdinaryCleanupTampers(t, ordinaryCleanupOptions{interrupt: "plan_published"}, map[string]ordinaryCleanupTamper{
		"latest-repair-missing": {"ordinary_cleanup_not_produced_by_latest_execution", func(t *testing.T, f ordinaryCleanedInventory) {
			if e := os.Remove(f.record(ordinaryCleanupExecutionName(op(f), 1))); e != nil {
				t.Fatal(e)
			}
		}},
		"interrupted-execution-missing": {"ordinary_cleanup_execution_history", func(t *testing.T, f ordinaryCleanedInventory) {
			// The repair names its recorded predecessor, which may not vanish.
			if e := os.Remove(f.record(ordinaryCleanupExecutionName(op(f), 0))); e != nil {
				t.Fatal(e)
			}
		}},
		"repair-prior-substituted": {"ordinary_cleanup_execution_history", func(t *testing.T, f ordinaryCleanedInventory) {
			var record ordinaryCleanupExecutionIntent
			rewriteInventoryJSON(t, f.record(ordinaryCleanupExecutionName(op(f), 0)), &record, func() { record.Execution.Preparation.SessionID = strings.Repeat("5d", 16) })
		}},
	})
}

// TestRebootInventoryCleanupReceiptDigestIsTheControlPlaneBinding pins the one
// fact the node cannot prove by itself: which of several self-valid receipts
// the control plane accepted. A substituted receipt still inventories, but its
// registered digest differs, so the control plane's typed binding refuses it.
func TestRebootInventoryCleanupReceiptDigestIsTheControlPlaneBinding(t *testing.T) {
	f := newOrdinaryCleanedInventory(t, ordinaryCleanupOptions{})
	binding := f.binding(t)
	substitute := f.result
	substitute.CompletedAt = substitute.CompletedAt.Add(time.Nanosecond)
	if substitute.SHA256() == "" || substitute.SHA256() == f.result.SHA256() {
		t.Fatal("substitute must be another self-valid receipt")
	}
	reforge(t, f.record(f.command.OperationID+".completed.json"), substitute)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("self-valid substitute refused by the node", e)
	}
	if RebootCleanedOwnerBound(g, binding) {
		t.Fatal("substituted receipt satisfies the accepted binding")
	}
}

// rebootCleanedCollectionFixtureFor builds a version 2 (cleaned owner)
// collection execution for owners[0] of an already built root. No retirement
// exists: the cleanup is the authority, bound by digest to the graph node.
func rebootCleanedCollectionFixtureFor(t *testing.T, q RecoveryInventoryRequest, binding RebootCleanedOwnerBinding, state string) rebootCollectionFixture {
	t.Helper()
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	project, machine := q.Owners[0].ProjectID, q.Owners[0].MachineID
	_, owners, operations := collectionSelected(g, project, machine)
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("3", 32), NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current, OldGenerationSHA256: q.OldGeneration.hash(), CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	if state == "" {
		state = filepath.Join(q.Root.AllowedParent.Path, "recovery-state")
		if e = os.Mkdir(state, 0700); e != nil {
			t.Fatal(e)
		}
	}
	identity, e := RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	policy := RebootRecoveryPolicy{StateDirectory: state, StateDirectoryIdentity: identity, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
	b := binding
	c := RebootCollectionCommand{Version: 2, OperationID: strings.Repeat("4", 32), ProjectID: project, MachineID: machine, SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, project, machine), Registration: registration, RegistrationSHA256: registration.SHA256(), Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: now, StorageLossAcknowledged: true, CleanedOwner: &b}
	if !c.ValidFor(g) {
		t.Fatal("invalid cleaned collection fixture")
	}
	authority := RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g)}
	grant, e := signer.SignCheckpoint(executiongrant.RebootCollectionScope, authority.SHA256(), q.NodeID, current.hash(), c.OperationID, now, now.Add(executiongrant.RebootCollectionMaxLifetime))
	if e != nil {
		t.Fatal(e)
	}
	in := RebootCollectionExecution{Command: c, Graph: g, Authority: authority, Grant: grant}
	if !in.Valid() {
		t.Fatal("invalid cleaned execution fixture")
	}
	return rebootCollectionFixture{Policy: policy, Execution: in, Observation: observation, Request: q, Proc: "/proc", PrivateKey: key}
}

// cleanedWithPeer is a cleaned owner next to an unrelated live peer.
func cleanedWithPeer(t *testing.T) ordinaryCleanedInventory {
	t.Helper()
	f := newOrdinaryCleanedInventory(t, ordinaryCleanupOptions{})
	f.add(collectionPeer, collectionPeer, 65537)
	f.q.Owners = append(f.q.Owners, RecoveryOwnerClaim{collectionPeer, strings.Repeat("1", 32), strings.Repeat("2", 32)})
	if f.q.Owners[0].OwnerOperationID != collectionOwner {
		t.Fatal("fixture owner differs from the collection selection")
	}
	return f
}

// TestRebootCollectionRemovesCleanedOwner registers a root holding a cleaned
// ordinary owner and a live peer, and runs the real typed collection executor
// with cleaned-owner authority: it creates the root fence (no retirement ever
// did), removes exactly the cleaned owner's remaining records, routes and
// directory, replays its receipt, and leaves the peer inventoriable and
// retirable byte for byte. Both orders against the peer's retirement work.
func TestRebootCollectionRemovesCleanedOwner(t *testing.T) {
	t.Run("cleaned-first", func(t *testing.T) {
		f := cleanedWithPeer(t)
		collection := rebootCleanedCollectionFixtureFor(t, f.q, f.binding(t), "")
		history := 0
		for _, n := range collection.Execution.Graph.Nodes {
			if strings.HasPrefix(n.Path, "fleet/"+collectionOwner+"/"+OrdinaryResumeCleanupFamily+"/") || strings.Contains(n.Path, ".ordinary-") {
				history++
			}
		}
		if history == 0 {
			t.Fatal("cleanup history not registered")
		}
		result, e := collection.run(nil)
		if e != nil {
			t.Fatal("collect", e)
		}
		collection.assertCollected(t, result)
		for _, route := range []string{f.id(), collectionOwner} {
			if _, e := os.Lstat(filepath.Join(collection.root(), "fleet", route+".json")); !os.IsNotExist(e) {
				t.Fatal("cleaned route remains", route, e)
			}
		}
		again, e := collection.run(nil)
		a, _ := json.Marshal(result)
		b, _ := json.Marshal(again)
		if e != nil || string(a) != string(b) {
			t.Fatal("receipt replay differs", e)
		}
		// The peer is then retired on the same registry: the cleaned
		// collection's fence and journals never block it.
		peer := f.q
		peer.Owners = []RecoveryOwnerClaim{f.q.Owners[1]}
		retireFixturePeer(t, peer, collection)
	})
	t.Run("peer-retired-first", func(t *testing.T) {
		f := cleanedWithPeer(t)
		retired := retireFixturePeer(t, f.q, rebootCollectionFixture{})
		collection := rebootCleanedCollectionFixtureFor(t, f.q, f.binding(t), retired.Policy.StateDirectory)
		collection.Policy = retired.Policy
		collection.PrivateKey = retired.PrivateKey
		collection.Execution.Grant = resignCollection(t, collection)
		result, e := collection.run(nil)
		if e != nil {
			t.Fatal("collect after peer retirement", e)
		}
		collection.assertCollected(t, result)
	})
}

// retireFixturePeer retires the live peer (owners[len-1]) through the real
// retirement executor, on prior's registry when given.
func retireFixturePeer(t *testing.T, q RecoveryInventoryRequest, prior rebootCollectionFixture) rebootCollectionFixture {
	t.Helper()
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal("peer inventory", e)
	}
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	peer := q.Owners[len(q.Owners)-1]
	_, owners, operations := collectionSelected(g, peer.ProjectID, peer.MachineID)
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("5", 32), NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current, OldGenerationSHA256: q.OldGeneration.hash(), CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	retirement := RebootRetirementCommand{Version: 1, ProjectID: peer.ProjectID, MachineID: peer.MachineID, OperationID: strings.Repeat("7c", 16), SelectedOwnerIDs: owners, SelectedOperationIDs: operations, Registration: registration, RegistrationSHA256: registration.SHA256(), FenceEpoch: 1, FenceSHA256: strings.Repeat("b", 64), IssuedAt: now, ProcessStateLossAcknowledged: true}
	if !retirement.ValidFor(g) {
		t.Fatal("invalid peer retirement fixture")
	}
	key := prior.PrivateKey
	if key == nil {
		if key, e = executiongrant.GenerateKey(); e != nil {
			t.Fatal(e)
		}
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	policy := prior.Policy
	if policy.StateDirectory == "" {
		state := filepath.Join(q.Root.AllowedParent.Path, "recovery-state")
		if e = os.Mkdir(state, 0700); e != nil {
			t.Fatal(e)
		}
		identity, e := RecoveryRegistryIdentity(state)
		if e != nil {
			t.Fatal(e)
		}
		policy = RebootRecoveryPolicy{StateDirectory: state, StateDirectoryIdentity: identity, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
	}
	grant, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, retirement.SHA256For(g), q.NodeID, current.hash(), retirement.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	observe := func(context.Context) (GenerationObservation, error) { return observation, nil }
	if _, e = RetireRegisteredRoot(context.Background(), policy, RebootRetirementExecution{Command: retirement, Graph: g, Grant: grant}, observe); e != nil {
		t.Fatal("retire peer", e)
	}
	return rebootCollectionFixture{Policy: policy, Observation: observation, Request: q, Proc: "/proc", PrivateKey: key}
}

func resignCollection(t *testing.T, f rebootCollectionFixture) executiongrant.Grant {
	t.Helper()
	signer, e := executiongrant.NewSigner(f.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	c := f.Execution.Command
	grant, e := signer.SignCheckpoint(executiongrant.RebootCollectionScope, f.Execution.Authority.SHA256(), c.Registration.NodeID, f.Observation.SHA256, c.OperationID, now, now.Add(executiongrant.RebootCollectionMaxLifetime))
	if e != nil {
		t.Fatal(e)
	}
	return grant
}

// TestRebootCollectionCleanedOwnerRefusals pins the cleaned-owner authority:
// a registry naming the cleaned machine in a retirement, a binding of another
// receipt digest, and crash recovery of the fence the collection creates.
func TestRebootCollectionCleanedOwnerRefusals(t *testing.T) {
	t.Run("retired-machine", func(t *testing.T) {
		f := cleanedWithPeer(t)
		collection := rebootCleanedCollectionFixtureFor(t, f.q, f.binding(t), "")
		// A retirement journal naming the cleaned machine: never a cleaned
		// owner's state.
		dir := filepath.Join(collection.Policy.StateDirectory, rebootRootKey(collection.root()))
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		writeFixtureFile(t, filepath.Join(dir, "root.json"), mustJSON(t, rebootRootFence{1, collection.Policy.NodeID, collection.Execution.Command.Registration.Root}))
		retirement := RebootRetirementCommand{Version: 1, OperationID: strings.Repeat("6", 32), ProjectID: collection.Execution.Command.ProjectID, MachineID: collection.Execution.Command.MachineID}
		writeFixtureFile(t, filepath.Join(dir, retirement.OperationID+".intent.json"), mustJSON(t, rebootRetirementIntent{Version: 1, Command: retirement}))
		if _, e := collection.run(nil); e == nil {
			t.Fatal("cleaned collection of a retired machine accepted")
		}
		collection.assertNothingRemoved(t)
	})
	t.Run("binding-digest", func(t *testing.T) {
		f := cleanedWithPeer(t)
		binding := f.binding(t)
		binding.RecordSHA256 = strings.Repeat("0", 64)
		g, e := InspectRecoveryInventory(context.Background(), f.q)
		if e != nil {
			t.Fatal(e)
		}
		if RebootCleanedOwnerBound(g, binding) {
			t.Fatal("binding of another receipt digest accepted")
		}
	})
	for _, stage := range []string{"registry_created", "root:written", "root:linked", "root:directory_synced", "intent:linked"} {
		t.Run("crash-"+stage, func(t *testing.T) {
			f := cleanedWithPeer(t)
			collection := rebootCleanedCollectionFixtureFor(t, f.q, f.binding(t), "")
			collection.stopAt(t, stage)
			result, e := collection.run(nil)
			if e != nil {
				t.Fatal("replay after crash", stage, e)
			}
			collection.assertCollected(t, result)
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
