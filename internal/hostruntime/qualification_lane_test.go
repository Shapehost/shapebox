//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func laneTestFleet(t *testing.T) *PersistentFleet {
	t.Helper()
	f := fleetTestFixture(t)
	f.ctx, f.cancel = context.WithCancel(context.Background())
	p := f.p
	p.Workspace = filepath.Join(f.p.Workspace, "qualification")
	// As qualificationLaneProfile marks every production lane profile.
	p.qualificationNetwork = true
	if e := os.Mkdir(p.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	f.qualification = &qualificationLane{profile: p, reserve: QualificationReserve{1, 768, 768}, capacity: func(string, int64, int64) error { return nil }, residue: func(context.Context, Profile) error { return nil }}
	if e := f.acquireRuntime(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		f.cancel()
		if f.runtimeLock != nil {
			f.runtimeLock.Close()
		}
	})
	return f
}
func TestQualificationReserveIsSeparateAndAlwaysCounted(t *testing.T) {
	f := laneTestFleet(t)
	f.p.RestrictedNetwork = true
	if !qualificationConfigurationFits(f.p, f.limits, QualificationReserve{1, 768, 768}, 3) {
		t.Fatal("valid distinct reserve rejected")
	}
	for _, reserve := range []QualificationReserve{{0, 768, 768}, {1, 767, 768}, {1, 768, 769}, {2, 1536, 1536}} {
		if qualificationConfigurationFits(f.p, f.limits, reserve, 8) {
			t.Fatal("unsupported reserve accepted")
		}
	}
	if qualificationConfigurationFits(f.p, f.limits, QualificationReserve{1, 768, 768}, 2) {
		t.Fatal("reserve exceeds CPU entitlement")
	}
	p := f.p
	p.UID = f.limits.UIDBase
	if qualificationConfigurationFits(p, f.limits, QualificationReserve{1, 768, 768}, 4) {
		t.Fatal("lane shares tenant identity")
	}
	var active, retained int64
	f.qualification.capacity = func(_ string, a, r int64) error { active, retained = a, r; return ErrBusy }
	if e := f.qualificationCapacity(2, 2); !errors.Is(e, ErrBusy) || active != 3 || retained != 3 {
		t.Fatal("headroom did not include idle reserve", e, active, retained)
	}
	if fleetFits(f.limits, 3, 3) {
		t.Fatal("lane silently expanded tenant budget")
	}
}
func TestQualificationFullJournalReplayUsesActualLaneGeneration(t *testing.T) {
	f := laneTestFleet(t)
	_, runner := fixture(t)
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	execute := func(ctx context.Context, p Profile, id string, _ PolicyObserver) (Receipt, error) {
		return run(ctx, p, id, runner, fixedGeneration)
	}
	first, e := f.runQualification(context.Background(), testID, policy, execute)
	if e != nil || !first.Success || first.ProfileSHA256 != profileHash(f.qualification.profile) || first.ProfileSHA256 == profileHash(f.p) {
		t.Fatal("lane generation not honest", first, e)
	}
	second, e := f.runQualification(context.Background(), testID, policy, execute)
	if e != nil || second.GenerationSHA256 != first.GenerationSHA256 || runner.calls != 1 {
		t.Fatal("qualification replay relaunched", e)
	}
	f.releaseIdle()
	if lock, e := persistentLock(f.p.Workspace); !errors.Is(e, ErrBusy) {
		if lock != nil {
			lock.Close()
		}
		t.Fatal("idle lane released legacy exclusion")
	}
}
func TestQualificationUnfinishedJournalBlocksStartButKeepsCleanupAvailable(t *testing.T) {
	f := laneTestFleet(t)
	p := f.qualification.profile
	dir := filepath.Join(p.Workspace, "operations")
	os.Mkdir(dir, 0700)
	writeExclusive(dir, testID+".intent.json", intent{OperationID: testID, ProfileSHA256: profileHash(p), GenerationSHA256: strings.Repeat("a", 64), StartedAt: time.Now()})
	if _, e := f.qualification.clean(context.Background()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("orphan intent accepted", e)
	}
	f.qualification.blocked = true
	if e := f.qualificationCapacity(0, 0); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("uncertainty allowed admission")
	}
	// Fleet inspection remains available; blocked qualification does not mark the
	// fleet closed or prevent the existing stop/delete dispatch methods.
	if f.closed {
		t.Fatal("uncertainty shut down cleanup owner")
	}
	if _, e := f.Inspect(context.Background(), testID); !errors.Is(e, ErrNotFound) {
		t.Fatal("cleanup inspection was gated by qualification", e)
	}
}
func TestQualificationRunAndFenceCloseRetainLeaseUntilFinished(t *testing.T) {
	for _, mode := range []string{"run", "fence"} {
		t.Run(mode, func(t *testing.T) {
			f := laneTestFleet(t)
			entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			finished := make(chan error, 1)
			wait := func(ctx context.Context) { close(entered); <-ctx.Done(); close(canceled); <-release }
			go func() {
				if mode == "run" {
					_, e := f.runQualification(context.Background(), testID, func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }, func(ctx context.Context, _ Profile, _ string, _ PolicyObserver) (Receipt, error) {
						wait(ctx)
						return Receipt{}, ctx.Err()
					})
					finished <- e
				} else {
					_, e := f.fenceQualification(context.Background(), testID, func(ctx context.Context, _ Profile, _ string) (FenceReceipt, error) {
						wait(ctx)
						return FenceReceipt{}, ctx.Err()
					})
					finished <- e
				}
			}()
			<-entered
			// Holding the lane activity marker must not hold the fleet mutex.
			inspected := make(chan struct{})
			go func() { f.mu.Lock(); f.mu.Unlock(); close(inspected) }()
			select {
			case <-inspected:
			case <-time.After(time.Second):
				t.Fatal("qualification held fleet mutex")
			}
			closed := make(chan error, 1)
			go func() { closed <- f.Close() }()
			<-canceled
			if lock, e := persistentLock(f.p.Workspace); !errors.Is(e, ErrBusy) {
				if lock != nil {
					lock.Close()
				}
				t.Fatal("Close released lease before cleanup")
			}
			close(release)
			if e := <-finished; !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			if e := <-closed; e != nil {
				t.Fatal(e)
			}
			lock, e := persistentLock(f.p.Workspace)
			if e != nil {
				t.Fatal("clean close did not release", e)
			}
			lock.Close()
		})
	}
}
func TestQualificationUnknownPoolClaimCannotBeHiddenByMissingJournal(t *testing.T) {
	tenant := poolEntry{Claim: poolClaim{Namespace: "ac-persistent-" + testID}, Active: true}
	if e := qualificationPoolClear(map[string]poolEntry{testID: tenant}); e != nil {
		t.Fatal("live tenant misclassified", e)
	}
	lane := poolEntry{Claim: poolClaim{Namespace: "ac-qualification-" + testID}, Active: true}
	if e := qualificationPoolClear(map[string]poolEntry{testID: lane}); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("orphan lane allocation accepted")
	}
	lane.Released = true
	if e := qualificationPoolClear(map[string]poolEntry{testID: lane}); e != nil {
		t.Fatal("released lane rejected", e)
	}
	if !validPoolNamespace(testID, "ac-qualification-"+testID) || validPoolNamespace(testID, "ac-qualification-other") {
		t.Fatal("namespace ownership weakened")
	}
}
func TestQualificationResidueAfterCleanupStaysBlocked(t *testing.T) {
	f := laneTestFleet(t)
	calls := 0
	f.qualification.residue = func(context.Context, Profile) error {
		calls++
		if calls > 2 {
			return ErrRecoveryRequired
		}
		return nil
	}
	_, e := f.runQualification(context.Background(), testID, func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }, func(context.Context, Profile, string, PolicyObserver) (Receipt, error) { return Receipt{}, nil })
	if !errors.Is(e, ErrRecoveryRequired) || !f.qualification.blocked {
		t.Fatal("cleanup residue lost admission fence", e)
	}
}

func TestQualificationKernelInventoryRejectsMetadataFreeResidue(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	for _, kind := range []string{"orphan-table", "addressless-veth"} {
		t.Run(kind, func(t *testing.T) {
			k := newPoolKernel()
			workspace := privatePoolWorkspace(t)
			ctx := context.Background()
			tenant := poolFixture(t, k, workspace, strings.Repeat("a", 32))
			if e := tenant.Setup(ctx, 200000); e != nil {
				t.Fatal(e)
			}
			entries, e := readPool(workspace)
			if e != nil {
				t.Fatal(e)
			}
			if e = qualificationPoolInventory(ctx, workspace, entries, k.run); e != nil {
				t.Fatal("owned live tenant rejected", e)
			}
			if kind == "orphan-table" {
				k.tables[""]["acpn_orphan"] = "unknown"
			} else {
				k.links[""]["acpoorphan"] = poolLink{Name: "acpoorphan", Index: 999}
			}
			if e = qualificationPoolInventory(ctx, workspace, entries, k.run); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("metadata-free kernel residue accepted", e)
			}
			// The inspection must not remove either unknown state or the live peer.
			if kind == "orphan-table" {
				if _, ok := k.tables[""]["acpn_orphan"]; !ok {
					t.Fatal("unknown table removed")
				}
			} else {
				if _, ok := k.links[""]["acpoorphan"]; !ok {
					t.Fatal("unknown link removed")
				}
			}
			if _, ok := k.links[""][tenant.net.outer]; !ok {
				t.Fatal("peer modified")
			}
		})
	}
}
func TestQualificationIdleAdmissionChecksKernelResidueForNoNICGuests(t *testing.T) {
	f := laneTestFleet(t)
	f.qualification.residue = func(context.Context, Profile) error { return ErrRecoveryRequired }
	if e := f.qualificationCapacity(0, 0); !errors.Is(e, ErrRecoveryRequired) || !f.qualification.blocked {
		t.Fatal("idle admission ignored unknown residue", e)
	}
}

func TestQualificationInventoryDoesNotRelaxSetupNamespaceChecks(t *testing.T) {
	requireForwarding(t)
	for _, kind := range []string{"foreign-table", "foreign-link"} {
		t.Run(kind, func(t *testing.T) {
			k := newPoolKernel()
			workspace := privatePoolWorkspace(t)
			ctx := context.Background()
			candidate := poolFixture(t, k, workspace, strings.Repeat("b", 32))
			namespace := "ac-persistent-" + strings.Repeat("b", 32)
			if kind == "foreign-table" {
				k.tables[namespace]["foreign"] = "foreign"
			} else {
				k.links[namespace]["unexpected"] = poolLink{Name: "unexpected", Index: 999}
			}
			owner, e := poolOwner()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = candidate.preflight(ctx, map[string]poolEntry{}, owner); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("setup candidate residue accepted", e)
			}
		})
	}
}

// A shutdown diagnostic must neither expose the original error nor change the
// recovery fence. Use private lease directories instead of the host identity lock.
func TestQualificationCloseDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, diagnostic string
	}{
		{"canceled", "qualification blocked (admission residue canceled)"},
		{"deadline", "qualification blocked (admission residue deadline)"},
		{"journal", "qualification blocked (admission journal recovery)"},
		{"residue", "qualification blocked (finish residue recovery)"},
		{"other", "qualification blocked (finish residue error)"},
		{"wait", "qualification close wait deadline"},
		{"clean", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := laneTestFleet(t)
				lane := f.qualification
				identity := t.TempDir()
				for slot, dir := range map[**os.File]string{&f.lock: f.dir, &f.identityLock: identity} {
					lease, err := persistentLock(dir)
					if err != nil {
						t.Fatal(err)
					}
					*slot = lease
					t.Cleanup(func() {
						if *slot != nil {
							(*slot).Close()
						}
					})
				}
				switch tc.name {
				case "canceled", "deadline", "journal":
					want := ErrRecoveryRequired
					if tc.name == "journal" {
						if err := os.Mkdir(filepath.Join(lane.profile.Workspace, "operations"), 0700); err != nil {
							t.Fatal(err)
						}
					} else {
						want = context.DeadlineExceeded
						if tc.name == "canceled" {
							want = context.Canceled
							f.cancel()
						}
						lane.residue = func(ctx context.Context, _ Profile) error {
							<-ctx.Done()
							return ctx.Err()
						}
					}
					if err := f.qualificationCapacity(0, 0); !errors.Is(err, want) {
						t.Fatalf("admission returned %v, want %v", err, want)
					}
				case "residue", "other", "clean":
					var cause error
					if tc.name != "clean" {
						cause = errors.New("/private/operation/" + testID)
						if tc.name == "residue" {
							cause = errors.Join(cause, ErrRecoveryRequired)
						}
					}
					lane.residue = func(context.Context, Profile) error { return cause }
					lane.done = make(chan struct{})
					if err := f.finishQualification(lane.profile, lane, lane.done); err != cause {
						t.Fatalf("finish error changed: %v", err)
					}
				case "wait":
					lane.done = make(chan struct{})
				}
				err := f.Close()
				if tc.diagnostic == "" {
					if err != nil {
						t.Fatal(err)
					}
				} else if !errors.Is(err, ErrRecoveryRequired) || err.Error() != tc.diagnostic+": "+ErrRecoveryRequired.Error() {
					t.Fatalf("unexpected shutdown error: %v", err)
				}
				for _, dir := range []string{f.p.Workspace, f.dir, identity} {
					lease, lockErr := persistentLock(dir)
					if lease != nil {
						lease.Close()
					}
					if err == nil && lockErr != nil || err != nil && !errors.Is(lockErr, ErrBusy) {
						t.Fatalf("close=%v, reacquire %s: %v", err, dir, lockErr)
					}
				}
			})
		})
	}
}
