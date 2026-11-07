package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerationChangeRejectsReplayWithoutRelaunch(t *testing.T) {
	changes := map[string]func(*HostGeneration){
		"boot":       func(g *HostGeneration) { g.BootID = "11234567-89ab-cdef-0123-456789abcdef" },
		"machine":    func(g *HostGeneration) { g.MachineIDHash = profileHash(Profile{}) },
		"kernel":     func(g *HostGeneration) { g.Kernel += "new" },
		"cpu":        func(g *HostGeneration) { g.CPUIdentitySHA256 = profileHash(Profile{}) },
		"helper":     func(g *HostGeneration) { g.HelperSHA256 = profileHash(Profile{}) },
		"workspace":  func(g *HostGeneration) { g.WorkspaceInode++ },
		"filesystem": func(g *HostGeneration) { g.FilesystemType++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			p, f := fixture(t)
			r, e := run(context.Background(), p, testID, f, fixedGeneration)
			if e != nil || !r.Success || r.Version != 2 {
				t.Fatal(r, e)
			}
			changed := func(ctx context.Context, p Profile) (HostGeneration, error) {
				g, e := fixedGeneration(ctx, p)
				change(&g)
				return g, e
			}
			if _, e = run(context.Background(), p, testID, f, changed); !errors.Is(e, ErrGenerationConflict) {
				t.Fatal(e)
			}
			if f.calls != 1 {
				t.Fatal("stale replay launched runtime")
			}
			next, e := run(context.Background(), p, "1123456789abcdef0123456789abcdef", f, changed)
			if e != nil || !next.Success || next.GenerationSHA256 == r.GenerationSHA256 || f.calls != 2 {
				t.Fatal(next, e)
			}
		})
	}
}
func TestGenerationDriftDuringSmokeCannotSucceed(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "changed", true: "unavailable"}[failed], func(t *testing.T) {
			p, f := fixture(t)
			calls := 0
			observe := func(ctx context.Context, p Profile) (HostGeneration, error) {
				g, e := fixedGeneration(ctx, p)
				calls++
				if calls > 1 {
					if failed {
						return HostGeneration{}, errors.New("host observation failed")
					}
					g.Kernel += "changed"
				}
				return g, e
			}
			r, e := run(context.Background(), p, testID, f, observe)
			if e != nil || r.Success || !r.Evidence.CleanupVerified || r.ErrorCode != "smoke_failed" {
				t.Fatal(r, e)
			}
			replay, e := run(context.Background(), p, testID, f, fixedGeneration)
			if e != nil || replay.Success || f.calls != 1 {
				t.Fatal(replay, e)
			}
		})
	}
}
func TestGenerationObservationFailureLeavesNoIntent(t *testing.T) {
	p, f := fixture(t)
	failed := func(context.Context, Profile) (HostGeneration, error) {
		return HostGeneration{}, errors.New("unavailable")
	}
	if _, e := run(context.Background(), p, testID, f, failed); e == nil {
		t.Fatal("accepted unavailable identity")
	}
	if _, e := os.Stat(filepath.Join(p.Workspace, "operations")); !os.IsNotExist(e) {
		t.Fatal("observation failure allocated journal", e)
	}
	if r, e := run(context.Background(), p, testID, f, fixedGeneration); e != nil || !r.Success {
		t.Fatal(r, e)
	}
}
func TestLegacyReceiptIsHistoricalOnly(t *testing.T) {
	p, f := fixture(t)
	r, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil {
		t.Fatal(e)
	}
	r.Version = 1
	r.HostGeneration = nil
	r.GenerationSHA256 = ""
	dir := filepath.Join(p.Workspace, "operations")
	write := func(name string, v any) {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(testID+".receipt.json", r)
	write(testID+".intent.json", intent{OperationID: testID, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt})
	if _, e = run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrGenerationConflict) {
		t.Fatal(e)
	}
	if f.calls != 1 {
		t.Fatal("legacy receipt relaunched")
	}
	if next, e := run(context.Background(), p, "1123456789abcdef0123456789abcdef", f, fixedGeneration); e != nil || !next.Success {
		t.Fatal(next, e)
	}
}
func TestCorruptGenerationBlocksWorkspace(t *testing.T) {
	p, f := fixture(t)
	r, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil {
		t.Fatal(e)
	}
	r.HostGeneration.Kernel += "tampered"
	b, _ := json.Marshal(r)
	if e = os.WriteFile(filepath.Join(p.Workspace, "operations", testID+".receipt.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = run(context.Background(), p, "1123456789abcdef0123456789abcdef", f, fixedGeneration); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if f.calls != 1 {
		t.Fatal("corrupt receipt did not block launch")
	}
}

func TestPolicyChangeDuringSmokeFailsReceipt(t *testing.T) {
	p, f := fixture(t)
	calls := 0
	observe := func(ctx context.Context, p Profile) (HostGeneration, error) {
		g, e := fixedGeneration(ctx, p)
		calls++
		g.PreflightPolicySHA256 = profileHash(p)
		if calls > 1 {
			g.PreflightPolicySHA256 = profileHash(Profile{})
		}
		return g, e
	}
	r, e := run(context.Background(), p, testID, f, observe)
	if e != nil || r.Success || !r.Evidence.CleanupVerified {
		t.Fatal(r, e)
	}
}
