package soak

import (
	"context"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/userclient"
)

// Model a committed admission whose response the caller never receives.
// The HTTP client replaces transport errors (including cancellation) with
// a generic error, so errors.Is(err, context.Canceled) alone cannot detect it.
type lostAdmission struct {
	*fakeCluster
	cancel context.CancelFunc
	lost   string
}

func (f *lostAdmission) lose(id, op string, err error) (string, string, error) {
	if err != nil {
		return id, op, err
	}
	f.lost = id
	f.cancel()
	return "", "", errors.New("API transport failed; mutation outcome may be unknown")
}

func (f *lostAdmission) Create(ctx context.Context) (string, string, error) {
	return f.lose(f.fakeCluster.Create(ctx))
}
func (f *lostAdmission) CreateSnapshot(ctx context.Context, machine string) (string, string, error) {
	return f.lose(f.fakeCluster.CreateSnapshot(ctx, machine))
}

type lostRestore struct{ *lostAdmission }

func (f lostRestore) CreateSnapshot(ctx context.Context, machine string) (string, string, error) {
	return f.fakeCluster.CreateSnapshot(ctx, machine)
}
func (f lostRestore) DeleteSnapshot(ctx context.Context, id string) (string, error) {
	if ctx.Err() != nil {
		return "", errors.New("API transport failed; mutation outcome may be unknown")
	}
	return f.fakeCluster.DeleteSnapshot(ctx, id)
}

func (f lostRestore) RestoreSnapshot(ctx context.Context, snapshot string) (string, string, error) {
	return f.lose(f.fakeCluster.RestoreSnapshot(ctx, snapshot))
}

func TestInterruptedAdmissionCannotClaimCleanDrain(t *testing.T) {
	for _, action := range []string{"create", "snapshot", "snapshot_restore"} {
		t.Run(action, func(t *testing.T) {
			f := newFakeCluster()
			r, _ := drainRunner(t, f, true, nil, nil)
			r.Rand = func(int) int { return 0 }
			r.Cfg.MaxMachines = 2
			r.phase.Store(PhaseSteady)
			if !r.runAction(t.Context(), 1, "create") {
				t.Fatal("missing source")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r.signal = ctx
			steady, stop := context.WithCancel(t.Context())
			defer stop()
			r.stopSteady = stop
			api := &lostAdmission{fakeCluster: f, cancel: cancel}
			r.API = api
			if action == "snapshot_restore" {
				r.API = lostRestore{api}
			}
			if !r.runAction(ctx, 1, action) || api.lost == "" {
				t.Fatal("did not lose a committed admission")
			}
			if steady.Err() == nil {
				t.Error("new work still scheduled")
			}
			if r.fleet.pending != 0 || (action != "snapshot" && r.fleet.reserveCreate(2)) || (action == "snapshot" && r.fleet.unconfirmed != 0) {
				t.Error("machine reservation lost or still pending")
			}
			r.phase.Store(PhaseDrain)
			if left := r.drain(context.WithoutCancel(ctx)); left != 1 {
				t.Errorf("drain reported %d remaining after losing a committed admission", left)
			}
			if action == "snapshot" {
				if len(f.machines) != 0 || f.snapshots[api.lost] != "ready" {
					t.Error("drain failed to distinguish known source from unconfirmed snapshot")
				}
			} else if len(f.machines) != 1 || f.machines[api.lost] == nil {
				t.Error("drain must delete only known machines")
			}
			for id, state := range f.snapshots {
				if id != api.lost && state != "deleted" {
					t.Error("confirmed snapshot was left behind")
				}
			}
		})
	}
}

type refusedCreate struct{ *fakeCluster }

func (refusedCreate) Create(context.Context) (string, string, error) {
	return "", "", &userclient.APIError{Status: 409, Code: "conflict"}
}

func TestRefusedCreateReleasesCapacity(t *testing.T) {
	r, _ := drainRunner(t, refusedCreate{newFakeCluster()}, false, nil, nil)
	r.phase.Store(PhaseSteady)
	if !r.runAction(t.Context(), 1, "create") || r.drain(t.Context()) != 0 || !r.fleet.reserveCreate(1) {
		t.Fatal("known refusal charged as an unresolved admission")
	}
}

func TestCancellationBeforeCreateDoesNotSubmit(t *testing.T) {
	f := newFakeCluster()
	r, _ := drainRunner(t, f, false, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.phase.Store(PhaseSteady)
	if !r.runAction(ctx, 1, "create") || len(f.machines) != 0 || r.drain(t.Context()) != 0 || !r.fleet.reserveCreate(1) {
		t.Fatal("pre-canceled create submitted or charged")
	}
}
