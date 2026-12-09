//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// ordinaryResumeInventory is a real protected root holding a launched,
// never-acknowledged ordinary V1 resume of a published checkpoint. The
// terminal recovery records are written by the executor's own exact writer in
// executor order (its protected source capture needs a signed qualification
// lane this root does not carry); failed-copy disposal runs the production
// disposal executor, which independently re-validates that terminal history.
type ordinaryResumeInventory struct {
	q        RecoveryInventoryRequest
	terminal OrdinaryResumeRecoveryResult
	disposed *OrdinaryResumeDisposalResult
	// repairs are the recorded recovery repair executions; undelivered is a
	// generation that was issued but never reached the helper.
	repairs     []OrdinaryResumeRecoveryRepairExecution
	undelivered OrdinaryResumeRecoveryRepairExecution
	original    OrdinaryResumeRecoveryExecution
	inventory   ordinaryRecoveryInventory
	add         func(string, string, uint32) PersistentOwnership
}

type ordinaryInventoryOptions struct {
	launchOnly bool // stop before any recovery record
	repaired   bool // terminal produced by a repair generation, one skipped
	sameIssue  bool // with repaired: the producing generation is issued at the first one's time
	dispose    bool
	interrupt  bool // dispose through an interrupted execution and repair
	// cleanable prepares the original owner for ordinary source cleanup:
	// its retained disks have the failed copy's sizes (the cleanup amounts
	// require it) and its source exit PID cannot exist on this host.
	cleanable bool
	// network, with inventoryFixtureRestricted, stages the restricted
	// resume's pool claim with these pool phases and writes only its
	// checkpoint-network request before the runtime is prepared, as
	// Resume does (inventoryCheckpointNetworkPartial).
	network []string
}

func (f ordinaryResumeInventory) base() string {
	return filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.q.Owners[0].OwnerOperationID)
}
func (f ordinaryResumeInventory) id() string {
	return f.terminal.Command.Resume.Identity.OperationID
}
func (f ordinaryResumeInventory) rel() string {
	return "fleet/" + f.q.Owners[0].OwnerOperationID + "/"
}

func currentBootID(t *testing.T) string {
	t.Helper()
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSpace(string(raw))
}

func newOrdinaryResumeInventory(t *testing.T, o ordinaryInventoryOptions) ordinaryResumeInventory {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root protected filesystem")
	}
	boot := currentBootID(t)
	inventoryFixtureBootID, inventoryFixtureMachineCommandSHA256 = boot, strings.Repeat("9", 64)
	t.Cleanup(func() { inventoryFixtureBootID, inventoryFixtureMachineCommandSHA256 = "", "" })
	if o.cleanable {
		inventoryFixtureSourcePID = 2000999981
		t.Cleanup(func() { inventoryFixtureSourcePID = 2000000101 })
	}
	q, _, claimed, payload, add := inventoryCheckpointFixture(t, nil, false)
	resume := claimed.Command
	m := resume.Manifest
	owner := q.Owners[0].OwnerOperationID
	root := q.FleetProfile.Workspace
	base := "fleet/" + owner + "/"
	workspace := filepath.Join(root, "fleet", owner)
	if o.cleanable {
		sizeOrdinaryCleanupOwner(t, root, base, owner, m.Artifacts.Root.Bytes, m.Artifacts.Data.Bytes)
	}
	id := resume.Identity.OperationID
	if q.OldGeneration.BootID != boot || m.Compatibility.HostBootID != boot {
		t.Fatal("fixture is not on the current boot")
	}
	// The launched failed copy: the complete jailed runtime of resume id.
	vmm, e := os.ReadFile(filepath.Join(workspace, "persistent-disks", owner, "firecracker"))
	if e != nil {
		t.Fatal(e)
	}
	work := filepath.Join(workspace, "persistent-disks", id)
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	if e = os.MkdirAll(jail, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name string, body []byte, mode os.FileMode, uid int) {
		t.Helper()
		if e := os.WriteFile(name, body, mode); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(name, mode); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(name, uid, uid); e != nil {
			t.Fatal(e)
		}
	}
	write(filepath.Join(work, "firecracker"), vmm, 0555, 0)
	write(filepath.Join(work, "jailer"), vmm, 0555, 0)
	write(filepath.Join(jail, "firecracker"), vmm, 0555, 0)
	write(filepath.Join(jail, "vmlinux"), vmm, 0600, 65536)
	write(filepath.Join(jail, "initrd"), vmm, 0600, 65536)
	write(filepath.Join(jail, "root.ext4"), make([]byte, m.Artifacts.Root.Bytes), 0600, 65536)
	write(filepath.Join(jail, "data.ext4"), make([]byte, m.Artifacts.Data.Bytes), 0600, 65536)
	relativeJail := base + "persistent-disks/" + id + "/jails/firecracker/" + id + "/root/"
	if payload(relativeJail+"checkpoint-memory.bin", m.Artifacts.Memory.Bytes, 0444) != m.Artifacts.Memory || payload(relativeJail+"checkpoint-state.bin", m.Artifacts.State.Bytes, 0444) != m.Artifacts.State {
		t.Fatal("backing payload differs from the manifest")
	}
	launchPID := 2000999994
	write(filepath.Join(jail, "firecracker.pid"), []byte(strconv.Itoa(launchPID)), 0600, 0)
	prepared := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: id, CommandSHA256: resume.SHA256(), ProfileSHA256: resume.ProfileSHA256, RuntimeProfileSHA256: m.Resources.SHA256(), NetworkMode: m.Source.NetworkMode, RuntimeUID: 65536, RuntimeGID: 65536, BootID: boot, Helper: ProcessIdentity{2000999991, 42}, Work: inventoryObject(t, work), Jail: inventoryObject(t, jail), RootDisk: inventoryObject(t, filepath.Join(jail, "root.ext4")), DataDisk: inventoryObject(t, filepath.Join(jail, "data.ext4")), Cgroup: ObjectIdentity{28, 999992}, Namespace: ObjectIdentity{4, 999993}, RootSize: m.Artifacts.Root.Bytes, DataSize: m.Artifacts.Data.Bytes, PreparedAtUTC: resume.IssuedAt.Add(time.Second)}
	if o.network != nil {
		inventoryCheckpointNetworkPartial(t, root, owner, resume, &prepared, o.network...)
	}
	preparedHash, e := prepared.SHA256()
	if e != nil || prepared.Validate() != nil {
		t.Fatal("prepared fixture", e)
	}
	launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: id, PreparedSHA256: preparedHash, Process: ProcessIdentity{launchPID, 44}, Executable: inventoryObject(t, filepath.Join(jail, "firecracker")), LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}
	inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", prepared)
	inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launched)
	out := ordinaryResumeInventory{q: q, add: add}
	if o.launchOnly {
		out.terminal.Command.Resume = resume
		return out
	}
	store, e := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	ownership, e := store.Ownership(context.Background(), m.CheckpointID, m.SHA256())
	store.Close()
	if e != nil || ownership.Phase != "resume_claimed" {
		t.Fatal("claimed ownership", e)
	}
	issued := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	c := OrdinaryResumeRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Resume: resume, ExpectedOwnership: ownership, Prepared: prepared, Launched: launched, HistoricalHelperSHA256: strings.Repeat("8", 64), HistoricalProvenanceSHA256: strings.Repeat("9", 64), RecoveryHelperSHA256: strings.Repeat("6", 64), IssuedAt: issued, NotBefore: issued.Add(OrdinaryResumeRecoveryGrantDrain)}
	if !c.Valid() {
		t.Fatal("invalid recovery command fixture")
	}
	// The six objects the recovery preparation pins, observed exactly as
	// pinBacking observes them.
	stat := func(name, path, sha string) resumeRetirementObject {
		var st unix.Stat_t
		if e := unix.Lstat(path, &st); e != nil {
			t.Fatal(e)
		}
		object := retirementStat(name, st)
		object.SHA256 = sha
		return object
	}
	out.inventory = ordinaryRecoveryInventory{Version: 1, CommandSHA256: c.SHA256(), SourceEvidenceSHA256: strings.Repeat("e", 64), Objects: []resumeRetirementObject{stat("work", work, ""), stat("jail", jail, ""), stat("root.ext4", filepath.Join(jail, "root.ext4"), ""), stat("data.ext4", filepath.Join(jail, "data.ext4"), ""), stat("checkpoint-memory.bin", filepath.Join(jail, "checkpoint-memory.bin"), m.Artifacts.Memory.SHA256), stat("checkpoint-state.bin", filepath.Join(jail, "checkpoint-state.bin"), m.Artifacts.State.SHA256)}}
	preparation := func(at time.Time, pid int) OrdinaryResumeRecoveryPreparation {
		p := OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: fmt.Sprintf("%032x", pid), InventorySHA256: snapshotHash(out.inventory), SourceEvidenceSHA256: out.inventory.SourceEvidenceSHA256, Executor: OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: boot, Process: ProcessIdentity{pid, 77}, Executable: ObjectIdentity{1, 9}, HelperSHA256: c.RecoveryHelperSHA256, ObservedAt: at}, PreparedAt: at, ExpiresAt: at.Add(time.Minute)}
		if !p.ValidFor(c) {
			t.Fatal("invalid recovery preparation fixture")
		}
		return p
	}
	repair := func(sequence int, repairID, prior, priorID string, at time.Time) OrdinaryResumeRecoveryRepairExecution {
		r := OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: sequence, RepairID: repairID, Command: c, PriorExecutionSHA256: prior, PriorRepairID: priorID, IssuedAt: at, NotBefore: at.Add(OrdinaryResumeRecoveryGrantDrain)}
		p := OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: r.SHA256(), RequestSHA256: strings.Repeat("b", 64), Preparation: preparation(r.NotBefore.Add(time.Second), 2000004000+sequence)}
		e := OrdinaryResumeRecoveryRepairExecution{Repair: r, Preparation: p}
		if !e.Valid() {
			t.Fatal("invalid repair fixture", sequence)
		}
		return e
	}
	rootfd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(rootfd)
	publish := func(dir, name string, v any) {
		t.Helper()
		if e := retirementWriteExactFrom(rootfd, dir, name, v, ordinaryRecoveryFamily); e != nil {
			t.Fatal("publish", name, e)
		}
	}
	directory, e := retirementEnsureDirectory(rootfd, ordinaryRecoveryFamily)
	if e != nil {
		t.Fatal(e)
	}
	unix.Close(directory)
	out.original = OrdinaryResumeRecoveryExecution{Command: c, Preparation: preparation(c.NotBefore.Add(time.Second), 2000003001)}
	publish("persistent-checkpoints", id+".ordinary-execution-intent.json", out.original)
	accepting := out.original
	if o.repaired {
		// Generation 1 reached the helper; generation 2 was issued but never
		// delivered; generation 3 names it and produced the receipt.
		first := repair(1, strings.Repeat("9", 32), out.original.SHA256(), "", c.NotBefore.Add(time.Minute))
		publish("persistent-checkpoints", first.Repair.RepairID+".ordinary-repair-intent.json", first)
		out.undelivered = repair(2, strings.Repeat("b", 32), first.SHA256(), first.Repair.RepairID, c.NotBefore.Add(3*time.Minute))
		thirdIssued := c.NotBefore.Add(5 * time.Minute)
		if o.sameIssue {
			thirdIssued = first.Repair.IssuedAt
		}
		third := repair(3, strings.Repeat("0", 32), out.undelivered.SHA256(), out.undelivered.Repair.RepairID, thirdIssued)
		publish("persistent-checkpoints", third.Repair.RepairID+".ordinary-repair-intent.json", third)
		out.repairs = []OrdinaryResumeRecoveryRepairExecution{first, third}
		accepting = third.OrdinaryExecution()
	}
	publish("persistent-checkpoints", id+".ordinary-terminal-intent.json", c)
	publish(ordinaryRecoveryFamily, id+".inventory.json", out.inventory)
	out.terminal = OrdinaryResumeRecoveryResult{Version: 1, Command: c, Preparation: accepting.Preparation, ExecutionSHA256: accepting.SHA256(), FenceSHA256: c.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("1", 64), ResourceInventorySHA256: strings.Repeat("2", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: accepting.Preparation.PreparedAt.Add(time.Second)}
	if !accepting.AcceptsResult(out.terminal) {
		t.Fatal("invalid terminal fixture")
	}
	publish("persistent-checkpoints", id+".ordinary-terminal.json", out.terminal)
	if !o.dispose {
		return out
	}
	exe, e := os.ReadFile("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(exe)
	fleet := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	d := OrdinaryResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Recovery: out.terminal, HelperSHA256: hex.EncodeToString(sum[:]), IssuedAt: time.Now().UTC()}
	if !d.Valid() {
		t.Fatal("invalid disposal command fixture")
	}
	prepare := func(r OrdinaryResumeDisposalRepair) OrdinaryResumeDisposalExecution {
		t.Helper()
		now := time.Now().UTC()
		p, e := fleet.PrepareOrdinaryResumeDisposal(context.Background(), OrdinaryResumeDisposalPreparationRequest{Repair: r, Version: 1, Command: d, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
		if e != nil {
			t.Fatal("disposal prepare", e)
		}
		return OrdinaryResumeDisposalExecution{Command: d, Preparation: p}
	}
	execution := prepare(OrdinaryResumeDisposalRepair{})
	if o.interrupt {
		if _, e = fleet.executeOrdinaryResumeDisposal(context.Background(), execution, func(point string) error {
			if point == "quarantine_renamed" {
				return ErrRecoveryRequired
			}
			return nil
		}); e == nil {
			t.Fatal("disposal interruption not reached")
		}
		if _, e = InspectRecoveryInventory(context.Background(), q); !isInventoryRefusal(e) {
			t.Fatal("interrupted disposal accepted", e)
		}
		execution = prepare(OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("8", 32), PriorExecutionSHA256: execution.SHA256()})
	}
	disposed, e := fleet.ExecuteOrdinaryResumeDisposal(context.Background(), execution)
	if e != nil {
		t.Fatal("dispose", e)
	}
	if replay, found, e := fleet.LookupOrdinaryResumeDisposal(context.Background(), d); e != nil || !found || replay.SHA256() != disposed.SHA256() {
		t.Fatal("disposal lookup", found, e)
	}
	out.disposed = &disposed
	return out
}

func ordinaryRefusal(e error) string {
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
		return ""
	}
	return refusal.Reason
}

func TestRebootInventoryAcceptsOrdinaryTerminalRecovery(t *testing.T) {
	f := newOrdinaryResumeInventory(t, ordinaryInventoryOptions{})
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("terminal ordinary recovery refused", e)
	}
	again, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || again.SHA256() != g.SHA256() {
		t.Fatal("read-only replay differs", e)
	}
	base, id := f.rel(), f.id()
	checkpoints := base + "persistent-checkpoints/"
	inventory := base + ordinaryRecoveryFamily + "/" + id + ".inventory.json"
	jail := base + "persistent-disks/" + id + "/jails/firecracker/" + id + "/root/"
	for _, edge := range [][2]string{
		{checkpoints + id + ".ordinary-execution-intent.json", checkpoints + id + ".resume-intent.json"},
		{checkpoints + id + ".ordinary-terminal-intent.json", checkpoints + id + ".ordinary-execution-intent.json"},
		{inventory, checkpoints + id + ".ordinary-terminal-intent.json"},
		{checkpoints + id + ".ordinary-terminal.json", inventory},
		{base + "checkpoint-artifacts/" + f.terminal.Command.Resume.Manifest.CheckpointID + ".ownership.json", checkpoints + id + ".ordinary-terminal.json"},
		{jail + "checkpoint-memory.bin", inventory},
		{jail + "root.ext4", inventory},
		{"fleet/" + id + ".json", "fleet/" + f.q.Owners[0].OwnerOperationID + ".json"},
	} {
		if !inventoryHasEdge(g, "command_parent", edge[0], edge[1]) {
			t.Fatal("missing typed edge", edge)
		}
	}
	backing := 0
	for _, n := range inventoryNodes(g, "backing") {
		if strings.HasPrefix(n.Path, jail) {
			backing++
		}
	}
	disks := 0
	for _, n := range inventoryNodes(g, "disk") {
		if strings.HasPrefix(n.Path, jail) {
			disks++
		}
	}
	if backing != 2 || disks != 2 {
		t.Fatal("retained failed copy not registered", backing, disks)
	}
}

func TestRebootInventoryAcceptsOrdinaryRepairGenerations(t *testing.T) {
	f := newOrdinaryResumeInventory(t, ordinaryInventoryOptions{repaired: true})
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("repaired terminal recovery refused", e)
	}
	checkpoints := f.rel() + "persistent-checkpoints/"
	first := checkpoints + f.repairs[0].Repair.RepairID + ".ordinary-repair-intent.json"
	third := checkpoints + f.repairs[1].Repair.RepairID + ".ordinary-repair-intent.json"
	if !inventoryHasEdge(g, "command_parent", first, checkpoints+f.id()+".ordinary-execution-intent.json") || !inventoryHasEdge(g, "command_parent", checkpoints+f.id()+".ordinary-terminal-intent.json", third) || !inventoryHasEdge(g, "command_parent", checkpoints+f.id()+".ordinary-terminal.json", third) {
		t.Fatal("repair generations not linked in executor order")
	}
}

// TestRebootInventoryAcceptsOrdinaryRepairEqualIssueTime pins executor parity:
// ordinaryRecoveryPriorExecution refuses a repair only when a recorded
// generation was issued later, so an equal issue time is executor-producible
// and must not make the root unregistrable.
func TestRebootInventoryAcceptsOrdinaryRepairEqualIssueTime(t *testing.T) {
	f := newOrdinaryResumeInventory(t, ordinaryInventoryOptions{repaired: true, sameIssue: true})
	if !f.repairs[0].Repair.IssuedAt.Equal(f.repairs[1].Repair.IssuedAt) {
		t.Fatal("fixture repairs are not issued at the same time")
	}
	if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
		t.Fatal("equal repair issue times refused", e)
	}
}

func TestRebootInventoryAcceptsOrdinaryFailedCopyDisposal(t *testing.T) {
	for name, o := range map[string]ordinaryInventoryOptions{"initial": {dispose: true}, "repaired": {repaired: true, dispose: true, interrupt: true}} {
		t.Run(name, func(t *testing.T) {
			f := newOrdinaryResumeInventory(t, o)
			g, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil {
				t.Fatal("disposed failed copy refused", e)
			}
			base, id := f.rel(), f.id()
			for _, n := range g.Nodes {
				if strings.Contains(n.Path, "persistent-disks/"+id) || strings.Contains(n.Path, ordinaryQuarantineFamily) {
					t.Fatal("disposed copy still registered", n.Path)
				}
			}
			family := base + ordinaryDisposalFamily + "/"
			disposed := base + "persistent-checkpoints/" + id + ".ordinary-disposed.json"
			last := family + ordinaryDisposalExecutionName(id, f.disposed.Preparation.Repair.Generation)
			if !inventoryHasEdge(g, "command_parent", disposed, family+id+".json") || !inventoryHasEdge(g, "command_parent", disposed, last) || !inventoryHasEdge(g, "command_parent", family+id+".json", base+"persistent-checkpoints/"+id+".ordinary-terminal.json") {
				t.Fatal("disposal not linked to its plan and execution")
			}
			if o.interrupt && !inventoryHasEdge(g, "command_parent", last, family+ordinaryDisposalExecutionName(id, 0)) {
				t.Fatal("disposal repair not linked to its prior execution")
			}
		})
	}
}

// TestRebootInventoryRefusesLaunchedOrdinaryResumeWithoutTerminal pins that a
// launched attempt with no acknowledged result and no terminal recovery stays
// refused: only completed terminal evidence is accepted.
func TestRebootInventoryRefusesLaunchedOrdinaryResumeWithoutTerminal(t *testing.T) {
	f := newOrdinaryResumeInventory(t, ordinaryInventoryOptions{launchOnly: true})
	if _, e := InspectRecoveryInventory(context.Background(), f.q); !isInventoryRefusal(e) {
		t.Fatal("unrecovered launched resume accepted", e)
	}
}

// reforge rewrites a record with a structurally valid value, so a refusal is
// about the binding rather than undecodable content.
func reforge(t *testing.T, name string, v any) {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
}

type ordinaryTamper struct {
	reason string // expected refusal reason, "" for any typed refusal
	change func(t *testing.T, f ordinaryResumeInventory)
}

func runOrdinaryTampers(t *testing.T, o ordinaryInventoryOptions, cases map[string]ordinaryTamper) {
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newOrdinaryResumeInventory(t, o)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			tc.change(t, f)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			reason := ordinaryRefusal(e)
			if reason == "" || (tc.reason != "" && reason != tc.reason) {
				t.Fatalf("tampered ordinary history not refused as %q: %v", tc.reason, e)
			}
		})
	}
}

// TestRebootInventoryRefusesTamperedOrdinaryRecovery mutates one fact of a
// terminal recovery with a retained failed copy at a time.
func TestRebootInventoryRefusesTamperedOrdinaryRecovery(t *testing.T) {
	remove := func(rel string) func(t *testing.T, f ordinaryResumeInventory) {
		return func(t *testing.T, f ordinaryResumeInventory) {
			if e := os.RemoveAll(filepath.Join(f.base(), rel)); e != nil {
				t.Fatal(e)
			}
		}
	}
	cp := func(f ordinaryResumeInventory, suffix string) string {
		return filepath.Join(f.base(), "persistent-checkpoints", f.id()+suffix)
	}
	jail := func(f ordinaryResumeInventory, name string) string {
		return filepath.Join(f.base(), "persistent-disks", f.id(), "jails", "firecracker", f.id(), "root", name)
	}
	runOrdinaryTampers(t, ordinaryInventoryOptions{}, map[string]ordinaryTamper{
		"terminal-missing": {"unbound_ordinary_resume_directory", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(cp(f, ".ordinary-terminal.json"))
		}},
		"fence-missing": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(cp(f, ".ordinary-terminal-intent.json"))
		}},
		"fence-substituted": {"", func(t *testing.T, f ordinaryResumeInventory) {
			c := f.terminal.Command
			c.HistoricalProvenanceSHA256 = strings.Repeat("4", 64)
			reforge(t, cp(f, ".ordinary-terminal-intent.json"), c)
		}},
		"execution-missing": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(cp(f, ".ordinary-execution-intent.json"))
		}},
		"execution-substituted": {"", func(t *testing.T, f ordinaryResumeInventory) {
			e := f.original
			e.Preparation.SessionID = strings.Repeat("f", 32)
			reforge(t, cp(f, ".ordinary-execution-intent.json"), e)
		}},
		"inventory-missing": {"", remove(ordinaryRecoveryFamily + "/" + strings.Repeat("f", 32) + ".inventory.json")},
		"inventory-object-changed": {"", func(t *testing.T, f ordinaryResumeInventory) {
			v := f.inventory
			v.Objects = append([]resumeRetirementObject(nil), v.Objects...)
			v.Objects[2].CtimeNS++
			reforge(t, filepath.Join(f.base(), ordinaryRecoveryFamily, f.id()+".inventory.json"), v)
		}},
		"retained-disk-touched": {"ordinary_retained_copy_object", func(t *testing.T, f ordinaryResumeInventory) {
			at := time.Now().Add(-time.Minute)
			if e := os.Chtimes(jail(f, "root.ext4"), at, at); e != nil {
				t.Fatal(e)
			}
		}},
		"retained-jail-changed": {"ordinary_retained_copy_object", func(t *testing.T, f ordinaryResumeInventory) {
			at := time.Now().Add(-time.Minute)
			if e := os.Chtimes(filepath.Dir(jail(f, "root.ext4")), at, at); e != nil {
				t.Fatal(e)
			}
		}},
		"retained-memory-content": {"", func(t *testing.T, f ordinaryResumeInventory) {
			file, e := os.OpenFile(jail(f, "checkpoint-memory.bin"), os.O_WRONLY, 0)
			if e != nil {
				t.Fatal(e)
			}
			file.WriteAt([]byte{1}, 0)
			file.Close()
		}},
		"retained-copy-removed": {"", remove("persistent-disks/" + strings.Repeat("f", 32))},
		"ownership-running": {"ordinary terminal ownership differs", func(t *testing.T, f ordinaryResumeInventory) {
			m := f.terminal.Command.Resume.Manifest
			store, e := openTestOwnedCheckpointStore(filepath.Join(f.base(), "checkpoint-artifacts"))
			if e != nil {
				t.Fatal(e)
			}
			defer store.Close()
			runtime := checkpoint.RuntimeIdentity{OperationID: f.id(), CommandSHA256: f.terminal.Command.Resume.SHA256(), HostBootID: f.q.OldGeneration.BootID, PID: f.terminal.Command.Launched.Process.PID, StartTicks: f.terminal.Command.Launched.Process.StartTicks, CgroupDevice: f.terminal.Command.Prepared.Cgroup.Device, CgroupInode: f.terminal.Command.Prepared.Cgroup.Inode}
			if _, e = store.RecordResumeRunning(context.Background(), m.CheckpointID, m.SHA256(), f.terminal.Command.Resume.ResumeIdentity(), runtime); e != nil {
				t.Fatal("record running", e)
			}
		}},
		"resume-acknowledged": {"", func(t *testing.T, f ordinaryResumeInventory) {
			raw, e := os.ReadFile(cp(f, ".resume-intent.json"))
			if e != nil {
				t.Fatal(e)
			}
			os.WriteFile(cp(f, ".resumed.json"), raw, 0600)
		}},
		"route-missing": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"))
		}},
		"route-restore-manifest": {"", func(t *testing.T, f ordinaryResumeInventory) {
			var route fleetEntry
			rewriteInventoryJSON(t, filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"), &route, func() { route.RestoreManifestSHA256 = f.terminal.Command.Resume.ManifestSHA256 })
		}},
		"recovery-operation-alias": {"ordinary recovery operation alias", func(t *testing.T, f ordinaryResumeInventory) {
			var route fleetEntry
			raw, e := os.ReadFile(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"))
			if e != nil || decode(raw, &route) != nil {
				t.Fatal("route", e)
			}
			route.OperationID = f.terminal.Command.OperationID
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+route.OperationID+".json", route)
		}},
		"recovery-staging-leftover": {"incomplete_ordinary_resume_history", func(t *testing.T, f ordinaryResumeInventory) {
			os.WriteFile(filepath.Join(f.base(), ordinaryRecoveryFamily, ".publish-"+f.id()+".ordinary-terminal.json.tmp"), []byte("{}"), 0600)
		}},
		"recovery-foreign-record": {"incomplete_ordinary_resume_history", func(t *testing.T, f ordinaryResumeInventory) {
			raw, _ := os.ReadFile(filepath.Join(f.base(), ordinaryRecoveryFamily, f.id()+".inventory.json"))
			os.WriteFile(filepath.Join(f.base(), ordinaryRecoveryFamily, strings.Repeat("3", 32)+".inventory.json"), raw, 0600)
		}},
		"recovery-directory-mode": {"ordinary_resume_directory_owner", func(t *testing.T, f ordinaryResumeInventory) {
			os.Chmod(filepath.Join(f.base(), ordinaryRecoveryFamily), 0750)
		}},
		"orphan-disposal-directory": {"unbound_ordinary_resume_directory", func(t *testing.T, f ordinaryResumeInventory) {
			os.Mkdir(filepath.Join(f.base(), ordinaryDisposalFamily), 0700)
		}},
		// A cleanup record without a completed receipt is pending cleanup
		// authority (the family itself is supported only as exact history).
		"cleanup-history": {"incomplete_ordinary_cleanup_history", func(t *testing.T, f ordinaryResumeInventory) {
			os.Mkdir(filepath.Join(f.base(), "ordinary-resume-cleanups"), 0700)
			os.WriteFile(filepath.Join(f.base(), "ordinary-resume-cleanups", strings.Repeat("3", 32)+".plan.json"), []byte("{}"), 0600)
		}},
		"terminal-collection": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.WriteFile(filepath.Join(f.base(), "checkpoint-artifacts", f.terminal.Command.Resume.Manifest.CheckpointID+".ordinary-collection-intent.json"), []byte("{}"), 0600)
		}},
	})
}

// TestRebootInventoryRefusesTamperedOrdinaryRepairHistory covers the recorded
// repair generations of a terminal recovery.
func TestRebootInventoryRefusesTamperedOrdinaryRepairHistory(t *testing.T) {
	repairPath := func(f ordinaryResumeInventory, r OrdinaryResumeRecoveryRepairExecution) string {
		return filepath.Join(f.base(), "persistent-checkpoints", r.Repair.RepairID+".ordinary-repair-intent.json")
	}
	runOrdinaryTampers(t, ordinaryInventoryOptions{repaired: true}, map[string]ordinaryTamper{
		"latest-repair-missing": {"ordinary terminal not produced by latest execution", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(repairPath(f, f.repairs[1]))
		}},
		"repair-after-terminal": {"ordinary terminal not produced by latest execution", func(t *testing.T, f ordinaryResumeInventory) {
			later := f.repairs[1]
			later.Repair.Sequence = 4
			later.Repair.RepairID = strings.Repeat("2", 32)
			later.Repair.PriorRepairID = f.repairs[1].Repair.RepairID
			later.Repair.PriorExecutionSHA256 = f.repairs[1].SHA256()
			later.Preparation.RepairSHA256 = later.Repair.SHA256()
			later.Preparation.Preparation.SessionID = strings.Repeat("e", 32)
			reforge(t, repairPath(f, later), later)
		}},
		"repair-session-reused": {"ordinary execution session reused", func(t *testing.T, f ordinaryResumeInventory) {
			// A later generation copying the accepting preparation verbatim.
			later := f.repairs[1]
			later.Repair.Sequence = 4
			later.Repair.RepairID = strings.Repeat("2", 32)
			later.Repair.PriorRepairID = f.repairs[1].Repair.RepairID
			later.Repair.PriorExecutionSHA256 = f.repairs[1].SHA256()
			later.Preparation.RepairSHA256 = later.Repair.SHA256()
			reforge(t, repairPath(f, later), later)
		}},
		"undelivered-generation-fabricated": {"", func(t *testing.T, f ordinaryResumeInventory) {
			// A different record under the skipped generation's identity.
			forged := f.undelivered
			forged.Preparation.Preparation.SessionID = strings.Repeat("c", 32)
			reforge(t, repairPath(f, forged), forged)
		}},
		"first-repair-wrong-prior": {"", func(t *testing.T, f ordinaryResumeInventory) {
			e := f.original
			e.Preparation.SessionID = strings.Repeat("d", 32)
			reforge(t, filepath.Join(f.base(), "persistent-checkpoints", f.id()+".ordinary-execution-intent.json"), e)
		}},
		"repair-staging-leftover": {"incomplete_ordinary_resume_history", func(t *testing.T, f ordinaryResumeInventory) {
			os.WriteFile(filepath.Join(f.base(), ordinaryRecoveryFamily, ".publish-"+f.repairs[0].Repair.RepairID+".ordinary-repair-intent.json.tmp"), []byte("{}"), 0600)
		}},
	})
}

// forgeDisposal re-derives a fully self-consistent disposal chain (plan,
// execution record and receipt) around a changed plan, so only bindings
// outside the disposal records themselves can refuse it.
func forgeDisposal(t *testing.T, f ordinaryResumeInventory, change func(*ordinaryDisposalPlan)) {
	t.Helper()
	family := filepath.Join(f.base(), ordinaryDisposalFamily)
	var plan ordinaryDisposalPlan
	rewriteInventoryJSON(t, filepath.Join(family, f.id()+".json"), &plan, func() { change(&plan) })
	d := *f.disposed
	d.Preparation.QuarantineSHA256 = snapshotHash(plan)
	execution := OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: d.Preparation}
	name := ordinaryDisposalExecutionName(f.id(), d.Preparation.Repair.Generation)
	var record ordinaryDisposalExecutionIntent
	rewriteInventoryJSON(t, filepath.Join(family, name), &record, func() { record.Execution = execution })
	result := ordinaryDisposalResultFor(execution, d.CompletedAt)
	if !execution.AcceptsResult(result) {
		t.Fatal("forged disposal is not self-consistent")
	}
	reforge(t, filepath.Join(f.base(), "persistent-checkpoints", f.id()+".ordinary-disposed.json"), result)
}

// TestRebootInventoryRefusesTamperedOrdinaryDisposal mutates one fact of an
// executor-written failed-copy disposal at a time.
func TestRebootInventoryRefusesTamperedOrdinaryDisposal(t *testing.T) {
	family := func(f ordinaryResumeInventory, name string) string {
		return filepath.Join(f.base(), ordinaryDisposalFamily, name)
	}
	runOrdinaryTampers(t, ordinaryInventoryOptions{dispose: true}, map[string]ordinaryTamper{
		"receipt-missing": {"unbound_ordinary_resume_directory", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(filepath.Join(f.base(), "persistent-checkpoints", f.id()+".ordinary-disposed.json"))
		}},
		"plan-missing": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(family(f, f.id()+".json"))
		}},
		"plan-changed": {"", func(t *testing.T, f ordinaryResumeInventory) {
			var plan ordinaryDisposalPlan
			rewriteInventoryJSON(t, family(f, f.id()+".json"), &plan, func() { plan.Objects[0].MtimeNS++ })
		}},
		"forged-plan-substitutes-disk": {"ordinary disposal plan binding", func(t *testing.T, f ordinaryResumeInventory) {
			forgeDisposal(t, f, func(p *ordinaryDisposalPlan) {
				for i := range p.Objects {
					if strings.HasSuffix(p.Objects[i].Name, "/root.ext4") {
						p.Objects[i].Inode++
					}
				}
			})
		}},
		"forged-plan-substitutes-executable": {"ordinary disposal plan binding", func(t *testing.T, f ordinaryResumeInventory) {
			forgeDisposal(t, f, func(p *ordinaryDisposalPlan) {
				for i := range p.Objects {
					if strings.HasSuffix(p.Objects[i].Name, "/root/firecracker") {
						p.Objects[i].Inode += 1000
					}
				}
			})
		}},
		"preserved-object-touched": {"ordinary disposal preserved objects changed", func(t *testing.T, f ordinaryResumeInventory) {
			owner := f.q.Owners[0].OwnerOperationID
			at := time.Now().Add(-time.Minute)
			if e := os.Chtimes(filepath.Join(f.base(), "persistent-disks", owner, "jails", "firecracker", owner, "root", "root.ext4"), at, at); e != nil {
				t.Fatal(e)
			}
		}},
		"execution-missing": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(family(f, ordinaryDisposalExecutionName(f.id(), 0)))
		}},
		"execution-generation-gap": {"", func(t *testing.T, f ordinaryResumeInventory) {
			raw, e := os.ReadFile(family(f, ordinaryDisposalExecutionName(f.id(), 0)))
			if e != nil {
				t.Fatal(e)
			}
			os.WriteFile(family(f, ordinaryDisposalExecutionName(f.id(), 2)), raw, 0600)
		}},
		"execution-staging-leftover": {"incomplete_ordinary_resume_history", func(t *testing.T, f ordinaryResumeInventory) {
			os.WriteFile(family(f, ".publish-"+f.id()+".json.tmp"), []byte("{}"), 0600)
		}},
		"copy-reappears": {"", func(t *testing.T, f ordinaryResumeInventory) {
			os.Mkdir(filepath.Join(f.base(), "persistent-disks", f.id()), 0700)
		}},
		"quarantine-not-empty": {"ordinary_resume_quarantine_not_empty", func(t *testing.T, f ordinaryResumeInventory) {
			os.Mkdir(filepath.Join(f.base(), ordinaryQuarantineFamily, f.id()), 0700)
		}},
		"quarantine-directory-missing": {"unbound_ordinary_resume_directory", func(t *testing.T, f ordinaryResumeInventory) {
			os.Remove(filepath.Join(f.base(), ordinaryQuarantineFamily))
		}},
		"disposal-directory-mode": {"ordinary_resume_directory_owner", func(t *testing.T, f ordinaryResumeInventory) {
			os.Chmod(filepath.Join(f.base(), ordinaryDisposalFamily), 0750)
		}},
		"disposal-operation-alias": {"ordinary disposal operation alias", func(t *testing.T, f ordinaryResumeInventory) {
			var route fleetEntry
			raw, e := os.ReadFile(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.id()+".json"))
			if e != nil || decode(raw, &route) != nil {
				t.Fatal("route", e)
			}
			route.OperationID = f.disposed.Command.OperationID
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+route.OperationID+".json", route)
		}},
	})
}

// TestRebootCollectionRemovesOrdinaryResumeHistory registers a root whose
// selected owner holds a disposed ordinary failed copy and its full recovery
// history next to an unrelated peer, retires that owner and runs typed storage
// collection with the real executors: every ordinary record is a registered
// owner node and is collected; the peer is unchanged.
func TestRebootCollectionRemovesOrdinaryResumeHistory(t *testing.T) {
	f := newOrdinaryResumeInventory(t, ordinaryInventoryOptions{repaired: true, dispose: true})
	f.add(collectionPeer, collectionPeer, 65537)
	f.q.Owners = append(f.q.Owners, RecoveryOwnerClaim{collectionPeer, strings.Repeat("1", 32), strings.Repeat("2", 32)})
	if f.q.Owners[0].OwnerOperationID != collectionOwner || f.q.Owners[0].ProjectID != strings.Repeat("d", 32) || f.q.Owners[0].MachineID != strings.Repeat("e", 32) {
		t.Fatal("fixture owner differs from the collection selection")
	}
	m := f.terminal.Command.Resume.Manifest
	holds := RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{{CheckpointID: m.CheckpointID, DiskMiB: 2 * (m.Resources.MemoryMiB + m.Resources.DiskMiB + 64)}}, ResumeCopies: []RebootCollectionCopyHold{}}
	collection := rebootCollectionFixtureFor(t, f.q, holds)
	ordinary := 0
	for _, n := range collection.Execution.Graph.Nodes {
		if strings.Contains(n.Path, ".ordinary-") || strings.Contains(n.Path, "/ordinary-resume-") {
			if n.OwnerOperationID != collectionOwner {
				t.Fatal("ordinary record not owned by the selected owner", n.Path)
			}
			ordinary++
		}
	}
	// execution, two repairs, fence, terminal, inventory, plan, one
	// execution record and the disposal receipt.
	if ordinary != 9 {
		t.Fatal("ordinary history not fully registered", ordinary)
	}
	selected := map[string]bool{}
	for _, id := range collection.Execution.Command.SelectedOperationIDs {
		selected[id] = true
	}
	if !selected[f.id()] || selected[f.terminal.Command.OperationID] || selected[f.disposed.Command.OperationID] {
		t.Fatal("selected operations differ", collection.Execution.Command.SelectedOperationIDs)
	}
	result, e := collection.run(nil)
	if e != nil {
		t.Fatal("collect", e)
	}
	collection.assertCollected(t, result)
	if _, e := os.Lstat(filepath.Join(collection.root(), "fleet", f.id()+".json")); !os.IsNotExist(e) {
		t.Fatal("ordinary alias route remains", e)
	}
}
