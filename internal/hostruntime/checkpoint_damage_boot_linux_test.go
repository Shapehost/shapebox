//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// The launch guard, file copies, ownership journals and workspace locks
// are real. Only the child and its runtime observations are simulated.
func (c *damageBootFixtureChild) launchRecord() LaunchedOwnership { return c.launched }

type damageBootFixtureChild struct {
	shutdown                                func(ShutdownEvidence, func(string, ShutdownEvidence) error) (ShutdownEvidence, error)
	failFence                               bool
	onInspect, onIdentity                   func()
	launched                                LaunchedOwnership
	startup                                 CheckpointDamageRecoveryResult
	starts, inspections, identities, fences int
}

func (c *damageBootFixtureChild) stopOwnedProcess() error {
	if c.failFence {
		return ErrRecoveryRequired
	}
	c.fences++
	return nil
}

func (c *damageBootFixtureChild) Inspect(ctx context.Context) (Evidence, error) {
	c.inspections++
	if c.onInspect != nil {
		c.onInspect()
	}
	return c.startup.Status.Evidence, ctx.Err()
}

func (c *damageBootFixtureChild) CheckpointRuntimeIdentity(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	c.identities++
	if c.onIdentity != nil {
		c.onIdentity()
	}
	return c.startup.Runtime, ctx.Err()
}

func checkDamageBoot(t *testing.T, action context.Context, f damageFenceFixture, cmd CheckpointDamageRecoveryCommand, launch *damageLaunch, child *damageBootFixtureChild, kind string, fault error) error {
	t.Helper()
	child.startup = damageStartupFixture(f.fleet, launch.claim)
	if !f.fleet.damageResultMatchesClaim(child.startup, launch.claim) {
		t.Fatal("invalid boot fixture")
	}
	if kind == "launch_boot_invalid" {
		child.startup.Status.Evidence.GuestBootID = f.resume.Manifest.Source.GuestBootID
	}
	result, err := f.fleet.runDamageBoot(action, launch, func(ctx context.Context, check func(context.Context) error) (damageBootChild, error) {
		child.starts++
		if e := checkStagedDamageHandoff(t, ctx, f, cmd, launch.p, check); e != nil {
			t.Fatal("staged launch", e)
		}
		o, e := readPersistentPrepared(launch.p.Workspace, cmd.Candidate.Identity.OperationID)
		if e != nil {
			t.Fatal("prepared startup identity", e)
		}
		child.startup.Runtime.CgroupDevice = o.Cgroup.Device
		child.startup.Runtime.CgroupInode = o.Cgroup.Inode
		hash, e := o.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		executable := filepath.Join(launch.p.Workspace, "persistent-disks", o.OperationID, "firecracker")
		launched := LaunchedOwnership{
			Version: 1, Scope: "persistent_linux_launch", OperationID: o.OperationID, PreparedSHA256: hash,
			Process:    ProcessIdentity{PID: child.startup.Runtime.PID, StartTicks: child.startup.Runtime.StartTicks},
			Executable: inventoryObject(t, executable), LaunchedAt: time.Now().UTC(),
		}
		if e := launched.Validate(o); e != nil {
			t.Fatal("invalid launched ownership", e)
		}
		child.launched = launched
		if kind == "launch_boot_executable" {
			launched.Executable.Inode++
		}
		writeUnspawnedFixtureRecord(t, launch.p.Workspace, o.OperationID+".launched.json", launched)
		if kind == "launch_boot_alloc" || kind == "launch_boot_containment" {
			path := filepath.Join(launch.p.Workspace, damageAllocationJournal, "prepared.json")
			if kind == "launch_boot_containment" {
				path = filepath.Join(launch.p.Workspace, "persistent-ownership", o.OperationID+".containment.json")
			}
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path+".replacement", raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(path+".replacement", path); e != nil {
				t.Fatal(e)
			}
		}
		if kind == "launch_boot_error" {
			return child, fault
		}
		return child, nil
	})
	if child.starts != 1 {
		t.Fatalf("boot starts=%d err=%v", child.starts, err)
	}
	path := filepath.Join(launch.p.Workspace, damageAllocationJournal, "completed.json")
	raw, readErr := os.ReadFile(path)
	sourceRaw, sourceErr := os.ReadFile(filepath.Join(filepath.Dir(f.journal()), damageWitnessName))
	if bootFixtureConfirmed(kind) {
		if err != nil || child.fences != 0 || child.inspections == 0 || child.identities == 0 ||
			!f.fleet.damageResultMatchesClaim(result, launch.claim) || result.Runtime != child.startup.Runtime ||
			result.Status.GuestBootID != child.startup.Status.GuestBootID {
			t.Fatal("invalid or prematurely fenced startup", err, child.fences)
		}
		bound, pin, e := readDamageRecord(launch.journal, "bound.json")
		var b damageStartupBinding
		if e != nil || decode(bound, &b) != nil || pin != launch.bound || !pin.valid() || b.ResultSHA256 != result.SHA256() || b.Started.SHA256 != snapshotHash(result.Status) || b.Intent.SHA256 != snapshotHash(damageHistoryIntent(result.Status)) {
			t.Fatal("unbound history", e)
		}
		var witness damageSourceWitness
		if sourceErr != nil || decode(sourceRaw, &witness) != nil || witness.Version != 1 || witness.CommandSHA256 != cmd.SHA256() || witness.ResultSHA256 != result.SHA256() || witness.Binding != pin || witness.Target != b.Workspace || witness.Claim.SHA256 != snapshotHash(launch.claim) || !witness.Source.Valid() || !witness.Fleet.Valid() || !witness.Journal.Valid() {
			t.Fatal("source witness mismatch", sourceErr)
		}
		history, e := openPrivateJournalBeneath(launch.root, persistentJournalName)
		if e != nil {
			t.Fatal(e)
		}
		defer history.Close()
		manager := &PersistentManager{p: launch.p}
		if _, e = manager.historyAt(history, result.Status.OperationID); e != nil {
			t.Fatal("manager cannot read projected startup", e)
		}
		if _, e = manager.historyAt(history, ""); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("ownerless startup admitted", e)
		}
		want, marshalErr := json.Marshal(result)
		if readErr != nil || marshalErr != nil || !bytes.Equal(raw, want) {
			t.Fatal("completed receipt mismatch", readErr, marshalErr)
		}
		return nil
	}
	if err == nil || result.Version != 0 || child.fences != 1 {
		t.Fatalf("failed boot version=%d fences=%d err=%v", result.Version, child.fences, err)
	}
	if launch.bound.valid() || launch.completed {
		t.Fatal("accepted ambiguous binding")
	}
	sourceFailure := strings.HasPrefix(kind, "launch_boot_source_")
	if sourceFailure {
		if sourceErr != nil || (len(sourceRaw) == 0) != (kind == "launch_boot_source_sync") {
			t.Fatal("unexpected source residue", sourceErr)
		}
	} else if !os.IsNotExist(sourceErr) {
		t.Fatal("early source publication", sourceErr)
	}
	if sourceFailure || kind == "launch_boot_dirsync" || kind == "launch_boot_bound_sync" || kind == "launch_boot_missing_started" || kind == "launch_boot_replaced_started" {
		var stored CheckpointDamageRecoveryResult
		if readErr != nil || decode(raw, &stored) != nil || !f.fleet.damageResultMatchesClaim(stored, launch.claim) ||
			stored.Runtime != child.startup.Runtime || stored.Status.GuestBootID != child.startup.Status.GuestBootID {
			t.Fatal("lost complete receipt after directory sync failure", readErr)
		}
	} else if kind == "launch_boot_sync" {
		if readErr != nil || len(raw) != 0 {
			t.Fatal("ambiguous receipt was not poisoned", readErr)
		}
	} else if !os.IsNotExist(readErr) {
		t.Fatal("failed boot published a receipt", readErr)
	}
	return err
}

func checkDamageBootClose(t *testing.T, fleet *PersistentFleet, root *os.File, child *damageBootFixtureChild) {
	t.Helper()
	if other, e := persistentLockAt(root); !errors.Is(e, ErrBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatal("workspace released before close", e)
	}
	if child.fences == 0 {
		id := child.startup.Status.OperationID
		attempt := fleet.damageAttempts[id]
		managed, ok := attempt.child.(*damageRuntimeManager)
		if !ok {
			t.Fatal("missing managed owner")
		}
		child.failFence = true
		if e := fleet.Close(); !errors.Is(e, ErrRecoveryRequired) || fleet.damageAttempts[id] != attempt || attempt.child != managed || !damageLockHeld(attempt.lock) {
			t.Fatal("uncertain fence released managed owner", e)
		}
		child.failFence = false
	}
	if e := fleet.Close(); e != nil {
		t.Fatal("held boot shutdown", e)
	}
	if child.starts != 1 || child.fences != 1 {
		t.Fatalf("after shutdown starts=%d fences=%d", child.starts, child.fences)
	}
	other, e := persistentLockAt(root)
	if e != nil {
		t.Fatal("workspace retained after successful fence", e)
	}
	other.Close()
}

func bootFixtureConfirmed(kind string) bool {
	return strings.HasPrefix(kind, "launch_boot_stop") || kind == "launch_boot" || kind == "launch_boot_afterstamp" || kind == "launch_boot_missing_manifest"
}

// Run after the launch callback and its borrowed descriptors are gone.
func checkHeldDamageReplay(t *testing.T, f damageFenceFixture, cmd CheckpointDamageRecoveryCommand, kind string, child *damageBootFixtureChild, fresh *PersistentFleet) {
	t.Helper()
	ctx := t.Context()
	refused := func(fleet *PersistentFleet, c CheckpointDamageRecoveryCommand) {
		t.Helper()
		if got, e := fleet.lookupHeldDamage(ctx, c); e == nil || got.Version != 0 {
			t.Fatal("unowned or changed startup admitted", e)
		}
	}
	refused(fresh, cmd)
	if !bootFixtureConfirmed(kind) {
		refused(f.fleet, cmd)
		if got, e := f.fleet.RecoverDamage(ctx, cmd, nil, nil, nil); !errors.Is(e, ErrRecoveryRequired) || got.Version != 0 {
			t.Fatal("failed attempt fell through to launch", e)
		}
		return
	}
	id := cmd.Candidate.Identity.OperationID
	workspace := filepath.Join(f.fleet.dir, id)
	raw, e := os.ReadFile(filepath.Join(workspace, damageAllocationJournal, "completed.json"))
	if e != nil {
		t.Fatal(e)
	}
	accepted := func() {
		t.Helper()
		n := child.inspections
		got, e := f.fleet.RecoverDamage(ctx, cmd, nil, nil, nil)
		encoded, marshalErr := json.Marshal(got)
		if e != nil || marshalErr != nil || !bytes.Equal(raw, encoded) || child.inspections != n+1 || child.starts != 1 || child.fences != 0 {
			t.Fatal("held result replay", e, marshalErr, child.inspections, n)
		}
	}
	accepted()
	other := cmd
	other.MachineCommandSHA256 = strings.Repeat("b", 64)
	if other.SHA256() == cmd.SHA256() {
		t.Fatal("unchanged fixture")
	}
	refused(f.fleet, other)
	n := child.inspections
	if _, e := f.fleet.resolveHeldDamage(ctx, "other", cmd.SHA256()); !errors.Is(e, ErrInvalid) {
		t.Fatal("malformed route", e)
	}
	for _, key := range [][2]string{{strings.Repeat("a", 32), cmd.SHA256()}, {id, other.SHA256()}} {
		if result, e := f.fleet.resolveHeldDamage(ctx, key[0], key[1]); !errors.Is(e, ErrRecoveryRequired) || result.Version != 0 || child.inspections != n {
			t.Fatal("wrong private route reached child", e)
		}
	}
	got, e := f.fleet.resolveHeldDamage(ctx, id, cmd.SHA256())
	if e != nil || got.Command.SHA256() != cmd.SHA256() || child.inspections != n+1 || child.starts != 1 {
		t.Fatal("private route", e)
	}
	checkDamageManager(t, f.fleet, fresh, got, child)
	if strings.HasPrefix(kind, "launch_boot_stop") {
		checkDamageShutdown(t, f.fleet, fresh, got, child, kind)
		return
	}
	accepted()
	if kind == "launch_boot_missing_manifest" {
		extra := filepath.Join(f.dir(), "unexpected")
		child.onInspect = func() {
			if err := os.WriteFile(extra, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		refused(f.fleet, cmd)
		child.onInspect = nil
		if err := os.Remove(extra); err != nil {
			t.Fatal(err)
		}
		accepted()
	}
	child.startup.Runtime.StartTicks++
	refused(f.fleet, cmd)
	child.startup.Runtime.StartTicks--
	child.startup.Status.Evidence.NetworkRebind = !child.startup.Status.Evidence.NetworkRebind
	refused(f.fleet, cmd)
	child.startup.Status.Evidence.NetworkRebind = !child.startup.Status.Evidence.NetworkRebind
	// A guest write is allowed after startup, but the file must stay put.
	disk := filepath.Join(workspace, filepath.Join(coldDiskComponents(id)...), checkpoint.DataFileName)
	changeIntegrityByte(t, disk)
	accepted()
	path := filepath.Join(workspace, persistentJournalName, id+".started.json")
	if kind == "launch_boot_afterstamp" {
		path = filepath.Join(filepath.Dir(f.journal()), damageWitnessName)
	}
	if kind == "launch_boot_missing_manifest" {
		path = filepath.Join(f.journal(), f.resume.Identity.OperationID+damageClaimSuffix)
	}
	replaced := false
	child.onInspect = func() {
		if !f.fleet.mu.TryLock() {
			t.Fatal("fleet locked across live probe")
		}
		f.fleet.mu.Unlock()
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path+".new", data, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Rename(path+".new", path); e != nil {
			t.Fatal(e)
		}
		replaced = true
	}
	refused(f.fleet, cmd)
	child.onInspect = nil
	if !replaced || child.fences != 0 {
		t.Fatal("missed replay mutation or fenced owned child")
	}
	refused(f.fleet, cmd)
}

func checkDamageManager(t *testing.T, f, fresh *PersistentFleet, r CheckpointDamageRecoveryResult, child *damageBootFixtureChild) {
	t.Helper()
	for _, wrapper := range []any{heldDamageProcess{}, &confirmedDamageChild{}, &damageRuntimeManager{}} {
		if _, ok := wrapper.(interface{ Stop() error }); ok {
			t.Fatal("ordinary teardown exposed")
		}
	}
	id := r.Status.OperationID
	a := f.damageAttempts[id]
	original, ok := a.child.(*confirmedDamageChild)
	if !ok {
		t.Fatal("lookup transferred process")
	}
	lock := a.lock
	ctx := t.Context()
	refused := func(call context.Context, fleet *PersistentFleet, start CheckpointDamageRecoveryResult, want error) {
		t.Helper()
		if status, err := fleet.manageDamageRuntime(call, start); !errors.Is(err, want) || status.Version != 0 {
			t.Fatal("handoff refusal", err)
		}
	}
	refused(ctx, fresh, r, ErrRecoveryRequired)
	other := r
	other.Runtime.StartTicks++
	before := child.inspections
	refused(ctx, f, other, ErrRecoveryRequired)
	if child.inspections != before {
		t.Fatal("different startup reached child")
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	last := child.identities + 2
	child.onIdentity = func() {
		if !f.mu.TryLock() {
			t.Fatal("runtime identity under fleet lock")
		}
		f.mu.Unlock()
		if child.identities == last {
			cancel()
		}
	}
	refused(canceled, f, r, context.Canceled)
	child.onIdentity = nil
	if a.child != original || child.fences != 0 || !damageLockHeld(lock) {
		t.Fatal("canceled transfer lost ownership")
	}
	// Even a successful final process probe must not hide a changed workspace.
	extra := filepath.Join(f.dir, id, "unexpected")
	last = child.identities + 2
	child.onIdentity = func() {
		if child.identities == last {
			if err := os.WriteFile(extra, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	refused(ctx, f, r, ErrRecoveryRequired)
	child.onIdentity = nil
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if a.child != original || !damageLockHeld(lock) {
		t.Fatal("changed target transferred")
	}
	var managed *damageRuntimeManager
	for i := 0; i < 2; i++ {
		n := child.inspections
		status, err := f.manageDamageRuntime(ctx, r)
		m, ok := a.child.(*damageRuntimeManager)
		if err != nil || !ok || m.child != original || m.startup != r.SHA256() || i > 0 && m != managed ||
			snapshotHash(status) != snapshotHash(r.Status) || child.inspections != n+1 || child.starts != 1 ||
			a.lock != lock || !damageLockHeld(lock) || f.managers[id] != nil || f.damageAttempts[id] != a {
			t.Fatal("manager handoff", err)
		}
		managed = m
	}
	refused(ctx, f, other, ErrRecoveryRequired)
}
