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
	launched                                LaunchedOwnership
	startup                                 CheckpointDamageRecoveryResult
	starts, inspections, identities, fences int
}

func (c *damageBootFixtureChild) stopOwnedProcess() error {
	c.fences++
	return nil
}

func (c *damageBootFixtureChild) Inspect(ctx context.Context) (Evidence, error) {
	c.inspections++
	return c.startup.Status.Evidence, ctx.Err()
}

func (c *damageBootFixtureChild) CheckpointRuntimeIdentity(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	c.identities++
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
	if kind == "launch_boot" || kind == "launch_boot_afterstamp" {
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
