//go:build linux

package hostruntime

// SEC-65 runtime hostile record cases for the root helper's own disk-record
// readers (the remainder of SEC-16), through hostpathtest.RunRecords: each
// reader gets a full state tree built by the product writers and every
// hostile record object, ancestor link, foreign root and check-to-open race
// listed there.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// sec65Recovery is the refusal of the helper's readers: ErrRecoveryRequired
// for a record that is not a private regular file, trusted's refusal of a
// planted link or foreign root, or the kernel's refusal returned unchanged.
func sec65Recovery(err error) bool {
	return errors.Is(err, ErrRecoveryRequired) || errors.Is(err, errUntrustedNamespace) || hostpathtest.KernelRefusal(err)
}

// sec65PoolReader reads the network pool claims (readPool, the reader every
// pool transaction and the tenant prune start from) over one intent record.
func sec65PoolReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	owner, err := poolOwner()
	if err != nil {
		t.Fatal(err)
	}
	id := hostpathtest.ValidID
	claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}
	if err = writePool(root, ".intent.json", claim); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{
		Root:   root,
		Target: filepath.Join(root, "persistent-network", id+".intent.json"),
		Read: func() error {
			records, err := readPool(root)
			if err == nil && records[id].Claim != claim {
				return fmt.Errorf("pool read a different claim: %+v", records[id])
			}
			return err
		},
		Refused: sec65Recovery,
	}
}

// sec65GuestExecReader reads the guest exec journal the way Exec does
// (execDirectory, then execInventory) over one intent.
func sec65GuestExecReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	id := hostpathtest.ValidID
	now := time.Now().UTC()
	in := guestExecIntent{Version: 1, ExecID: id, CommandSHA256: sec16Hash, StartOperationID: id[:31] + "1", StartedAt: now, RetainUntil: now.Add(time.Hour)}
	dir, err := execDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, id+".intent.json", in); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, id+".intent.json"), Nlink: true, Refused: sec65Recovery, Read: func() error {
		dir, err := execDirectory(root)
		if err != nil {
			return err
		}
		records, err := execInventory(dir, time.Now().UTC())
		if err == nil && (records[id].CommandSHA256 != in.CommandSHA256 || records[id].StartOperationID != in.StartOperationID) {
			return fmt.Errorf("exec journal read a different intent: %+v", records[id])
		}
		return err
	}}
}

// sec65GuestFileReader reads the guest file journal the way the file
// operations do (fileDirectory, then fileInventory) over one intent.
func sec65GuestFileReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	id := hostpathtest.ValidID
	now := time.Now().UTC()
	in := guestFileIntent{Version: 1, FileID: id, CommandSHA256: sec16Hash, StartOperationID: id[:31] + "1", StartedAt: now, RetainUntil: now.Add(time.Hour)}
	dir, err := fileDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, id+".intent.json", in); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, id+".intent.json"), Nlink: true, Refused: sec65Recovery, Read: func() error {
		dir, err := fileDirectory(root)
		if err != nil {
			return err
		}
		records, err := fileInventory(context.Background(), dir, time.Now().UTC())
		if err == nil && (records[id].CommandSHA256 != in.CommandSHA256 || records[id].StartOperationID != in.StartOperationID) {
			return fmt.Errorf("file journal read a different intent: %+v", records[id])
		}
		return err
	}}
}

// sec65OrdinaryCleanupReader reads an ordinary resume cleanup journal record
// the way the cleanup lookups do: the workspace opened without following,
// then ordinaryCleanupRead below its family directory.
func sec65OrdinaryCleanupReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	name := hostpathtest.ValidID + ".completed.json"
	record := map[string]any{"version": 1, "operation_id": hostpathtest.ValidID}
	open := func() (int, error) {
		return unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	fd, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = ordinaryCleanupWrite(fd, name, record); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(root, ordinaryCleanupJournalDirectory, name), Nlink: true, Refused: sec65Recovery, Read: func() error {
		fd, err := open()
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var out map[string]any
		if err = ordinaryCleanupRead(fd, name, &out); err == nil && out["operation_id"] != hostpathtest.ValidID {
			return fmt.Errorf("cleanup journal read a different record: %v", out)
		}
		return err
	}}
}

// sec65Inventory is the reboot inventory's refusal: a typed
// RecoveryInventoryRefusal, or a kernel refusal returned unchanged.
func sec65Inventory(err error) bool {
	var refusal *RecoveryInventoryRefusal
	return errors.As(err, &refusal) || sec65Recovery(err)
}

// sec65RebootInventoryReader inspects a reboot inventory whose owner's
// runtime was retired by the real recovery writer and targets the recovery
// intent the inventory reads back.
func sec65RebootInventoryReader(t *testing.T) hostpathtest.Record {
	q, owner, _ := deadOwnerRecoveryFixture(t)
	root := q.FleetProfile.Workspace
	want, err := InspectRecoveryInventory(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(root, "fleet", owner, "persistent-recovery", owner+".intent.json"), Nlink: true, Refused: sec65Inventory, Read: func() error {
		g, err := InspectRecoveryInventory(context.Background(), q)
		if err == nil && g.SHA256() != want.SHA256() {
			return fmt.Errorf("inventory read a different graph")
		}
		return err
	}}
}

// sec65RuntimeContextReader inspects an inventory with one qualified-lane
// runtime context (special files in the owner's jail) and targets the
// prepared ownership record the context's provenance is read from.
func sec65RuntimeContextReader(t *testing.T) hostpathtest.Record {
	q, _ := specialFixture(t)
	owner := q.Owners[0].OwnerOperationID
	root := q.FleetProfile.Workspace
	want, err := InspectRecoveryInventory(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(want.RuntimeContexts) != 1 {
		t.Fatalf("fixture has %d runtime contexts", len(want.RuntimeContexts))
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(root, "fleet", owner, "persistent-ownership", owner+".prepared.json"), Nlink: true, Refused: sec65Inventory, Read: func() error {
		g, err := InspectRecoveryInventory(context.Background(), q)
		if err == nil && (g.SHA256() != want.SHA256() || len(g.RuntimeContexts) != 1) {
			return fmt.Errorf("inventory read a different graph")
		}
		return err
	}}
}

// sec65ResumeRetirementPlanReader reads a prior resume retirement plan
// (readResumeRetirementPlan, the replay step of PrepareCheckpointResume-
// Retirement) published by the plan writer, retirementWriteExact.
func sec65ResumeRetirementPlanReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	id := hostpathtest.ValidID
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	dir, err := retirementEnsureDirectory(fd, "checkpoint-resume-retirements")
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(dir)
	plan := map[string]any{"version": 1, "operation_id": id}
	if err = retirementWriteExact(fd, "checkpoint-resume-retirements", id+".json", plan); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "checkpoint-resume-retirements", id+".json")
	want, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: root, Target: target, Refused: sec65Recovery, Read: func() error {
		var stage string
		raw, err := readResumeRetirementPlan(root, id, &stage)
		if err == nil && !bytes.Equal(raw, want) {
			return fmt.Errorf("plan reader read different bytes")
		}
		return err
	}}
}

func sec65Readers() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "network-pool-claims", Build: sec65PoolReader},
		{Name: "guest-exec-intents", NeedsRoot: true, Build: sec65GuestExecReader},
		{Name: "guest-file-intents", NeedsRoot: true, Build: sec65GuestFileReader},
		{Name: "ordinary-cleanup-journal", NeedsRoot: true, Build: sec65OrdinaryCleanupReader},
		{Name: "resume-retirement-plan", NeedsRoot: true, Build: sec65ResumeRetirementPlanReader},
		{Name: "reboot-inventory", NeedsRoot: true, Build: sec65RebootInventoryReader},
		{Name: "recovery-runtime-context", NeedsRoot: true, Build: sec65RuntimeContextReader},
	}
}

func TestSEC65HostileRecordsRefusedByHelperReaders(t *testing.T) {
	hostpathtest.RunRecords(t, sec65Readers())
}
