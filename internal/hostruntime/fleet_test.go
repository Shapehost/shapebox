//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fleetTestFixture(t *testing.T) *PersistentFleet {
	t.Helper()
	p, _ := fixture(t)
	dir := filepath.Join(p.Workspace, "fleet")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return &PersistentFleet{ctx: context.Background(), p: p, dir: dir, limits: FleetLimits{UIDBase: 200000, GIDBase: 300000, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 1536}, managers: map[string]*PersistentManager{}}
}
func fleetTestRoute(t *testing.T, f *PersistentFleet, owner, id string, shapes ...*runtimeprofile.Shape) fleetEntry {
	t.Helper()
	return fleetTestRouteWithCommand(t, f, owner, id, strings.Repeat("a", 64), shapes...)
}
func fleetTestRouteWithCommand(t *testing.T, f *PersistentFleet, owner, id, command string, shapes ...*runtimeprofile.Shape) fleetEntry {
	t.Helper()
	if f.managers[owner] == nil {
		p := f.p
		if len(shapes) > 0 {
			p.RuntimeProfile = cloneRuntimeProfile(shapes[0])
			p.RuntimeProfileSHA256 = profileRuntimeHash(shapes[0])
		}
		p.UID = f.limits.UIDBase + uint32(len(f.managers))
		p.GID = f.limits.GIDBase + uint32(len(f.managers))
		p.Workspace = filepath.Join(f.dir, owner)
		p.PersistentNetworkMode = "isolated_no_nic"
		p.networkWorkspace = f.p.Workspace
		if e := os.Mkdir(p.Workspace, 0700); e != nil {
			t.Fatal(e)
		}
		f.managers[owner] = &PersistentManager{ctx: context.Background(), p: p}
	}
	v := fleetEntry{RuntimeProfile: cloneRuntimeProfile(f.managers[owner].p.RuntimeProfile), RuntimeProfileSHA256: f.managers[owner].p.RuntimeProfileSHA256, RuntimeUID: f.managers[owner].p.UID, RuntimeGID: f.managers[owner].p.GID, Version: 1, Owner: owner, OperationID: id, CommandSHA256: command, NetworkMode: "isolated_no_nic", ProfileSHA256: profileHash(f.p)}
	if e := writeExclusive(f.dir, id+".json", v); e != nil {
		t.Fatal(e)
	}
	return v
}
func fleetTestTerminal(t *testing.T, m *PersistentManager, v fleetEntry, complete bool) PersistentStatus {
	t.Helper()
	dir := filepath.Join(m.p.Workspace, "persistent")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		t.Fatal(e)
	}
	s := PersistentStatus{RuntimeProfile: cloneRuntimeProfile(m.p.RuntimeProfile), RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ProfileSHA256: profileHash(m.p), State: "starting", NetworkMode: "isolated_no_nic", StartedAt: time.Now().UTC().Add(-time.Minute)}
	if e := writeExclusive(dir, v.OperationID+".intent.json", s); e != nil {
		t.Fatal(e)
	}
	if complete {
		end := s.StartedAt.Add(time.Second)
		s.State = "stopped"
		s.StoppedAt = &end
		s.Evidence.CleanupVerified = true
		if e := writeExclusive(dir, v.OperationID+".stopped.json", s); e != nil {
			t.Fatal(e)
		}
	}
	return s
}
func TestFleetRoutesReserveUntilTerminalProof(t *testing.T) {
	f := fleetTestFixture(t)
	a := strings.Repeat("1", 32)
	b := strings.Repeat("2", 32)
	va := fleetTestRoute(t, f, a, a)
	vb := fleetTestRoute(t, f, b, b)
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	active, retained, e := f.usage(entries)
	if e != nil || active != 2 || retained != 2 {
		t.Fatal(active, retained, e)
	}
	// Exact replay of an unstarted route reserves its existing slot only once.
	activeAgain, retainedAgain, e := f.usage(entries)
	if e != nil || activeAgain != active || retainedAgain != retained {
		t.Fatal(activeAgain, retainedAgain, e)
	}
	fleetTestTerminal(t, f.managers[a], va, true)
	active, retained, e = f.usage(entries)
	if e != nil || active != 1 || retained != 2 {
		t.Fatal("stop released wrong dimension", active, retained, e)
	}
	if !fleetFits(f.limits, 2, 2) || fleetFits(f.limits, 2, 3) {
		t.Fatal("compute/disk accounting boundary")
	}
	fleetTestTerminal(t, f.managers[b], vb, false)
	if _, _, e = f.usage(entries); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("uncertain intent counted as free", e)
	}
}
func TestFleetUncertaintyRetainsBaseLock(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("1", 32)
	v := fleetTestRoute(t, f, owner, owner)
	fleetTestTerminal(t, f.managers[owner], v, false)
	if e := f.acquireRuntime(); e != nil {
		t.Fatal(e)
	}
	defer f.runtimeLock.Close()
	f.releaseIdle()
	if lock, e := persistentLock(f.p.Workspace); !errors.Is(e, ErrBusy) {
		if lock != nil {
			lock.Close()
		}
		t.Fatal("uncertainty released base runtime fence", e)
	}
}
func TestFleetLegacyOwnershipMustBeRetired(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncertain", true: "stopped-retained"}[complete], func(t *testing.T) {
			m := persistentFixture(t)
			historyFixture(t, m, complete)
			if e := fleetLegacyClear(m.p, nil); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("legacy ownership hidden", e)
			}
		})
	}
	m := persistentFixture(t)
	if e := fleetLegacyClear(m.p, nil); e != nil {
		t.Fatal("empty legacy workspace rejected", e)
	}
}
func TestFleetRouteIdentityAndOrphanDirectoryFailClosed(t *testing.T) {
	for _, kind := range []string{"orphan", "nonhex-operation", "mode-mismatch"} {
		t.Run(kind, func(t *testing.T) {
			f := fleetTestFixture(t)
			owner := strings.Repeat("1", 32)
			switch kind {
			case "orphan":
				if e := os.Mkdir(filepath.Join(f.dir, owner), 0700); e != nil {
					t.Fatal(e)
				}
			case "nonhex-operation":
				v := fleetTestRoute(t, f, owner, owner)
				v.OperationID = strings.Repeat("z", 32)
				if e := writeExclusive(f.dir, v.OperationID+".json", v); e != nil {
					t.Fatal(e)
				}
			case "mode-mismatch":
				v := fleetTestRoute(t, f, owner, owner)
				v.OperationID = strings.Repeat("2", 32)
				v.NetworkMode = "restricted_ipv4_egress"
				if e := writeExclusive(f.dir, v.OperationID+".json", v); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := f.entries(); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("unsafe route accepted", kind, e)
			}
		})
	}
}
func TestFleetSuccessorAccountingChargesOneOwner(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("1", 32)
	first := fleetTestRoute(t, f, owner, owner)
	fleetTestTerminal(t, f.managers[owner], first, true)
	next := fleetTestRoute(t, f, owner, strings.Repeat("2", 32))
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	active, retained, e := f.usage(entries)
	if e != nil || active != 1 || retained != 1 {
		t.Fatal("successor double charged owner", active, retained, e)
	}
	fleetTestTerminal(t, f.managers[owner], next, true)
	active, retained, e = f.usage(entries)
	if e != nil || active != 0 || retained != 1 {
		t.Fatal(active, retained, e)
	}
}
func TestFleetDeletionProofReleasesOnlyBoundOwner(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("1", 32)
	v := fleetTestRoute(t, f, owner, owner)
	m := f.managers[owner]
	fleetTestTerminal(t, m, v, true)
	dir := filepath.Join(m.p.Workspace, "persistent-deletions")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	r := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: v.OperationID, CommandSHA256: v.CommandSHA256, DeleteOperationID: strings.Repeat("f", 32), ProfileSHA256: profileHash(m.p), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
	if e := writeExclusive(dir, v.OperationID+".receipt.json", r); e != nil {
		t.Fatal(e)
	}
	other := strings.Repeat("2", 32)
	fleetTestRoute(t, f, other, other)
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	active, retained, e := f.usage(entries)
	if e != nil || active != 1 || retained != 1 {
		t.Fatal("deletion released unrelated owner", active, retained, e)
	}
	altered := entries[v.OperationID]
	altered.CommandSHA256 = strings.Repeat("b", 64)
	entries[v.OperationID] = altered
	if _, _, e = f.usage(entries); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("mismatched deletion proof released reservation", e)
	}
}

func TestFleetRejectsDuplicateOwnerUID(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("1", 32)
	first := fleetTestRoute(t, f, owner, owner)
	other := strings.Repeat("2", 32)
	duplicate := first
	duplicate.Owner = other
	duplicate.OperationID = other
	if e := writeExclusive(f.dir, other+".json", duplicate); e != nil {
		t.Fatal(e)
	}
	if _, e := f.entries(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("distinct owners share UID", e)
	}
}

func TestIdleFleetRechecksLegacyOwnershipUnderLock(t *testing.T) {
	f := fleetTestFixture(t)
	if e := f.acquireRuntime(); e != nil {
		t.Fatal(e)
	}
	f.releaseIdle()
	legacy := &PersistentManager{ctx: context.Background(), p: f.p}
	historyFixture(t, legacy, true)
	if e := f.acquireRuntime(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("legacy disks admitted outside fleet accounting", e)
	}
	if f.runtimeLock != nil {
		t.Fatal("rejected acquisition retained lock")
	}
	lock, e := persistentLock(f.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	lock.Close()
}

func TestFleetDurableProfileAccountingAndRestartBinding(t *testing.T) {
	f := fleetTestFixture(t)
	a := strings.Repeat("1", 32)
	b := strings.Repeat("2", 32)
	next := strings.Repeat("3", 32)
	large := runtimeprofile.Legacy()
	large.VCPUs = 2
	large.MemoryMiB = 1024
	large.DiskMiB = 512
	va := fleetTestRoute(t, f, a, a)
	vb := fleetTestRoute(t, f, b, b, &large)
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	_, _, r, e := f.resourceUsage(entries)
	if e != nil || r != (fleetResources{3, 2304, 1792}) {
		t.Fatal(r, e)
	}
	fleetTestTerminal(t, f.managers[a], va, true)
	fleetTestTerminal(t, f.managers[b], vb, true)
	entries, e = f.entries()
	if e != nil {
		t.Fatal(e)
	}
	_, _, r, e = f.resourceUsage(entries)
	if e != nil || r != (fleetResources{0, 0, 1792}) {
		t.Fatal(r, e)
	}
	// Replay the exact explicit create through separately decoded route pointers.
	got, e := f.StartProfile(context.Background(), b, vb.CommandSHA256, vb.NetworkMode, &large)
	if e != nil || got.State != "stopped" {
		t.Fatal(got, e)
	}
	changed := large
	changed.PidsMax++
	if _, e = f.StartProfile(context.Background(), b, vb.CommandSHA256, vb.NetworkMode, &changed); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("changed create shape accepted", e)
	}
	spec := RestartSpec{OperationID: next, CommandSHA256: strings.Repeat("b", 64), PreviousOperationID: b, PreviousCommandSHA256: vb.CommandSHA256, DiskOwnerOperationID: b, Generation: 2}
	if _, e = f.RestartProfile(context.Background(), spec, vb.NetworkMode, &changed); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("restart resize accepted", e)
	}
	if _, e = os.Lstat(filepath.Join(f.dir, next+".json")); !os.IsNotExist(e) {
		t.Fatal("rejected restart published route", e)
	}
	// A pending successor reserves the existing owner's compute and disk once.
	fleetTestRoute(t, f, b, next, &large)
	entries, e = f.entries()
	if e != nil {
		t.Fatal(e)
	}
	_, _, r, e = f.resourceUsage(entries)
	if e != nil || r != (fleetResources{2, 1536, 1792}) {
		t.Fatal(r, e)
	}
	// A restart cache mismatch cannot reinterpret trusted durable reservations.
	f.managers[b].p.RuntimeProfile = &changed
	if _, _, _, e = f.resourceUsage(entries); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("cached owner mismatch accepted", e)
	}
}
func TestFleetDurableSuccessorShapeMismatchFailsClosed(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("1", 32)
	shape := runtimeprofile.Legacy()
	v := fleetTestRoute(t, f, owner, owner, &shape)
	v.OperationID = strings.Repeat("2", 32)
	shape.PidsMax++
	v.RuntimeProfile = &shape
	v.RuntimeProfileSHA256 = shape.SHA256()
	if e := writeExclusive(f.dir, v.OperationID+".json", v); e != nil {
		t.Fatal(e)
	}
	if _, e := f.entries(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("successor shape mutation accepted", e)
	}
}
func TestFleetExplicitProfileDeletionReleasesBoundReservation(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("1", 32)
	shape := runtimeprofile.Legacy()
	shape.MemoryMiB = 1024
	shape.DiskMiB = 512
	v := fleetTestRoute(t, f, owner, owner, &shape)
	m := f.managers[owner]
	fleetTestTerminal(t, m, v, true)
	dir := filepath.Join(m.p.Workspace, "persistent-deletions")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	receipt := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: owner, CommandSHA256: v.CommandSHA256, DeleteOperationID: strings.Repeat("f", 32), ProfileSHA256: profileHash(m.p), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
	if e := writeExclusive(dir, owner+".receipt.json", receipt); e != nil {
		t.Fatal(e)
	}
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	_, _, resources, e := f.resourceUsage(entries)
	if e != nil || resources != (fleetResources{}) {
		t.Fatal("explicit owner reservation not released", resources, e)
	}
}

func TestFleetCanceledCreateReservations(t *testing.T) {
	for _, stage := range []string{"before admission", "during admission", "retry existing route"} {
		t.Run(stage, func(t *testing.T) {
			f := laneTestFleet(t)
			owner := strings.Repeat("1", 32)
			existing := fleetTestRoute(t, f, owner, owner)
			id := strings.Repeat("2", 32)
			if stage == "retry existing route" {
				id = owner
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if stage == "before admission" {
				cancel()
			}
			checked := false
			f.qualification.capacity = func(string, int64, int64) error {
				checked = true
				cancel()
				return nil
			}
			if _, err := f.Start(ctx, id, existing.CommandSHA256); !errors.Is(err, context.Canceled) {
				t.Fatal("expected canceled create", err)
			}
			if checked != (stage != "before admission") {
				t.Fatal("unexpected admission check", checked)
			}
			entries, err := f.entries()
			if err != nil || len(entries) != 1 || !sameFleetEntry(entries[owner], existing) {
				t.Fatal("cancellation changed the published routes", err)
			}
			active, retained, resources, err := f.resourceUsage(entries)
			if err != nil || active != 1 || retained != 1 || resources != (fleetResources{1, 768, 768}) {
				t.Fatal("expected only the original reservation", active, retained, resources, err)
			}
			if len(f.managers) != 1 || f.managers[owner].session != nil {
				t.Fatal("unexpected manager or active session")
			}
			if _, err := os.Stat(filepath.Join(f.dir, owner, "persistent")); !os.IsNotExist(err) {
				t.Fatal("unexpected launch journal", err)
			}
		})
	}
}
