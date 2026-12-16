package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cancelOnAdmission(t *testing.T, f *PersistentFleet) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	capacity := f.qualification.capacity
	f.qualification.capacity = func(string, int64, int64) error {
		f.qualification.capacity = capacity
		cancel()
		return nil
	}
	return ctx
}

func TestFleetCanceledRestartRoute(t *testing.T) {
	f := laneTestFleet(t)
	owner := strings.Repeat("1", 32)
	prior := fleetTestRoute(t, f, owner, owner)
	fleetTestTerminal(t, f.managers[owner], prior, true)
	spec := RestartSpec{
		OperationID: strings.Repeat("2", 32), CommandSHA256: prior.CommandSHA256,
		PreviousOperationID: owner, PreviousCommandSHA256: prior.CommandSHA256,
		DiskOwnerOperationID: owner, Generation: 2,
	}
	ctx := cancelOnAdmission(t, f)
	if _, err := f.Restart(ctx, spec); !errors.Is(err, context.Canceled) || ctx.Err() == nil {
		t.Fatal("restart did not stop at admission", err)
	}
	entries, err := f.entries()
	if err != nil || len(entries) != 1 || !sameFleetEntry(entries[owner], prior) {
		t.Fatal("changed routes", err)
	}
	active, retained, usage, err := f.resourceUsage(entries)
	if err != nil || active != 0 || retained != 1 || usage != (fleetResources{DiskMiB: 768}) {
		t.Fatal("restart charged compute or lost retained disk", active, retained, usage, err)
	}

	// Once the route exists a canceled attempt cannot free it.
	pending := fleetTestRoute(t, f, owner, spec.OperationID)
	ctx = cancelOnAdmission(t, f)
	if _, err = f.Restart(ctx, spec); !errors.Is(err, context.Canceled) || ctx.Err() == nil {
		t.Fatal("pending restart did not stop at admission", err)
	}
	entries, err = f.entries()
	if err != nil || len(entries) != 2 || !sameFleetEntry(entries[spec.OperationID], pending) {
		t.Fatal("lost published restart", err)
	}
	active, retained, usage, err = f.resourceUsage(entries)
	if err != nil || active != 1 || retained != 1 || usage != (fleetResources{1, 768, 768}) {
		t.Fatal("pending restart reservation", active, retained, usage, err)
	}

}

func TestFleetCanceledSnapshotRestoreRoute(t *testing.T) {
	for _, stage := range []string{sec90FleetNone, sec90FleetRouted} {
		t.Run(stage, func(t *testing.T) {
			x := newSEC90Fleet(t, stage, false)
			defer func() {
				if x.f.runtimeLock != nil {
					x.f.runtimeLock.Close()
				}
			}()
			ctx := cancelOnAdmission(t, x.f)
			started := false
			_, err := x.f.restoreSnapshot(ctx, x.s, func(m *PersistentManager) (PersistentStatus, error) { started = true; return x.start(m) })
			if !errors.Is(err, context.Canceled) || ctx.Err() == nil || started {
				t.Fatal("restore did not stop at admission", started, err)
			}
			if stage == sec90FleetNone {
				snp58Absent(t, x.routePath(), stage)
				snp58Absent(t, x.ws, stage)
			} else if _, err = os.Stat(x.routePath()); err != nil {
				t.Fatal("lost published route", err)
			}
			snp58Absent(t, filepath.Join(x.refsDir(), x.id()+".json"), stage)
			snp58Absent(t, x.marker(restoreMarkerName), stage)

			// Retry the same spec with a fresh context. Stop before cloning,
			// after both the route and reference have been published.
			snp58Interrupt(t, x, "create", "exclusive:"+restoreMarkerName, 1)
			if err = x.references(); !errors.Is(err, ErrBusy) {
				t.Fatal("pending restore did not hold snapshot", err)
			}
		})
	}
}
