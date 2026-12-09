//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CKP-10 slice S2: the damage fence through the real fleet route, on a real
// published checkpoint of every fenceable class.

type damageFenceFixture struct {
	damageFleetFixture
	q RecoveryInventoryRequest
}

func newDamageFenceFixture(t *testing.T, claim bool) damageFenceFixture {
	t.Helper()
	inventoryFixtureMachineCommandSHA256 = strings.Repeat("9", 64)
	t.Cleanup(func() { inventoryFixtureMachineCommandSHA256 = "" })
	q, _, claimed, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, claim)
	root := q.FleetProfile.Workspace
	fleet := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	return damageFenceFixture{damageFleetFixture: damageFleetFixture{fleet: fleet, resume: claimed.Command, root: root, owner: q.Owners[0].OwnerOperationID}, q: q}
}

func (f damageFenceFixture) journal() string {
	return filepath.Join(f.root, "fleet", f.owner, "persistent-checkpoints")
}

// sameBoot observes exactly the checkpoint's own host, boot and architecture.
func (f damageFenceFixture) sameBoot(context.Context, Profile) (checkpoint.Compatibility, error) {
	return f.resume.Manifest.Compatibility, nil
}

// fenceCommand probes through the fleet route and builds the command the
// control plane would issue from the accepted diagnosis.
func (f damageFenceFixture) fenceCommand(t *testing.T) CheckpointDamageFenceCommand {
	t.Helper()
	q := damageProbeFor(f.resume)
	o, e := f.fleet.ProbeCheckpointDamage(context.Background(), q)
	if e != nil || !o.ValidFor(q) {
		t.Fatal("probe", e)
	}
	return CheckpointDamageFenceCommand{Version: 1, OperationID: strings.Repeat("f2", 16), Observation: o, IssuedAt: time.Now().UTC()}
}

func TestCheckpointDamageFenceFleetRouteEveryClass(t *testing.T) {
	for _, c := range damageFleetCases() {
		t.Run(c.name, func(t *testing.T) {
			f := newDamageFenceFixture(t, false)
			c.damage(t, f.damageFleetFixture)
			cmd := f.fenceCommand(t)
			if c.class == checkpoint.DamageIntact || c.class == checkpoint.DamageUnclassified {
				// Nothing to fence, and a damaged ownership journal
				// (§6 Q10) stays held with no path.
				if cmd.Valid() {
					t.Fatal("an intact or unclassified diagnosis is fenceable")
				}
				if _, e := f.fleet.fenceCheckpointDamageReceipt(context.Background(), cmd, f.sameBoot, nil); !errors.Is(e, ErrInvalid) {
					t.Fatal("fenced", e)
				}
				return
			}
			if !cmd.Valid() {
				t.Fatal("invalid fence command")
			}
			before := strictDamageTree(t, f.root)
			out, e := f.fleet.fenceCheckpointDamageReceipt(context.Background(), cmd, f.sameBoot, nil)
			if e != nil || out.Replayed() || !out.Result.ValidFor(cmd) || out.Result.Diagnosis.Class != c.class {
				t.Fatal("fence", e)
			}
			// The fence wrote exactly its receipt: the store, the source
			// disks and every other record are unchanged.
			after := strictDamageTree(t, f.root)
			receipt := filepath.Join("fleet", f.owner, "persistent-checkpoints", f.resume.Identity.OperationID+checkpointDamageFenceSuffix)
			journal := filepath.Join("fleet", f.owner, "persistent-checkpoints")
			if len(after) != len(before)+1 {
				t.Fatalf("the fence changed the workspace:\n%v\n%v", before, after)
			}
			j := 0
			for i := range after {
				if after[i].path == receipt {
					continue
				}
				if after[i].path != before[j].path || (after[i] != before[j] && after[i].path != journal && !strings.HasSuffix(after[i].path, ".lock")) {
					t.Fatalf("the fence changed %s", after[i].path)
				}
				j++
			}
			// Replay: the same command answers the helper's own receipt.
			again, e := f.fleet.fenceCheckpointDamageReceipt(context.Background(), cmd, f.sameBoot, nil)
			if e != nil || !again.Replayed() || snapshotHash(again.Result) != snapshotHash(out.Result) {
				t.Fatal("replay", e)
			}
			found, ok, e := f.fleet.LookupCheckpointDamageFence(context.Background(), cmd)
			if e != nil || !ok || snapshotHash(found) != snapshotHash(out.Result) {
				t.Fatal("lookup", e)
			}
			other := cmd
			other.OperationID = strings.Repeat("f3", 16)
			if _, e = f.fleet.fenceCheckpointDamageReceipt(context.Background(), other, f.sameBoot, nil); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("another fence of the same resume", e)
			}
			if _, _, e = f.fleet.LookupCheckpointDamageFence(context.Background(), other); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("lookup of another fence", e)
			}
			// From now on no legacy mutation of this owner is admitted.
			if c.strict {
				if e = f.strictAdmits(t); !errors.Is(e, ErrRecoveryRequired) {
					t.Fatal("the strict prelaunch admission admitted a fenced owner", e)
				}
			}
			if e = checkpointResumeFence(f.journal(), f.resume.Identity.OperationID); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("resume fence", e)
			}
			if f.fleet.checkpointActivities[f.owner] != nil {
				t.Fatal("the fence left its activity")
			}
		})
	}
}

func TestCheckpointDamageFenceRefusals(t *testing.T) {
	ctx := context.Background()
	flip := func(t *testing.T, f damageFenceFixture, name string) {
		t.Helper()
		changeIntegrityByte(t, filepath.Join(f.dir(), name))
	}
	noReceipt := func(t *testing.T, f damageFenceFixture) {
		t.Helper()
		if _, e := os.Lstat(filepath.Join(f.journal(), f.resume.Identity.OperationID+checkpointDamageFenceSuffix)); !os.IsNotExist(e) {
			t.Fatal("a refused fence wrote its receipt", e)
		}
	}
	t.Run("damage changed after the diagnosis", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		flip(t, f, checkpoint.MemoryFileName)
		cmd := f.fenceCommand(t)
		flip(t, f, checkpoint.RootFileName)
		if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("fenced a changed checkpoint", e)
		}
		noReceipt(t, f)
	})
	t.Run("same class, other observation", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		flip(t, f, checkpoint.MemoryFileName)
		cmd := f.fenceCommand(t)
		flip(t, f, checkpoint.StateFileName) // still D1, another object
		if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("fenced other observations of the same class", e)
		}
		noReceipt(t, f)
	})
	t.Run("another boot", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		flip(t, f, checkpoint.MemoryFileName)
		cmd := f.fenceCommand(t)
		rebooted := func(context.Context, Profile) (checkpoint.Compatibility, error) {
			c := f.resume.Manifest.Compatibility
			c.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
			if c.HostBootID == f.resume.Manifest.Compatibility.HostBootID {
				t.Fatal("fixture boot")
			}
			return c, nil
		}
		if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, rebooted, nil); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("fenced on another boot (Q6)", e)
		}
		noReceipt(t, f)
	})
	t.Run("claimed resume", func(t *testing.T) {
		// The probe refuses a claimed capture; build the diagnosis directly
		// and show the fence refuses it too.
		f := newDamageFenceFixture(t, true)
		flip(t, f, checkpoint.MemoryFileName)
		q := damageProbeFor(f.resume)
		d, e := diagnoseCheckpointDamage(ctx, f.fleet.managerProfile(t, f.owner), f.resume.Manifest, q.Trigger)
		if e != nil {
			t.Fatal(e)
		}
		o := CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: d}
		cmd := CheckpointDamageFenceCommand{Version: 1, OperationID: strings.Repeat("f2", 16), Observation: o, IssuedAt: time.Now().UTC()}
		if !cmd.Valid() {
			t.Fatal("fixture")
		}
		if _, e = f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("fenced a claimed resume", e)
		}
		noReceipt(t, f)
	})
	t.Run("launch marker", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		flip(t, f, checkpoint.MemoryFileName)
		cmd := f.fenceCommand(t)
		inventoryJSON(t, f.root, "fleet/"+f.owner+"/persistent-ownership/"+f.resume.Identity.OperationID+".prepared.json", map[string]string{})
		if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); e == nil {
			t.Fatal("fenced a resume with a launch marker")
		}
		noReceipt(t, f)
	})
	t.Run("deletion in progress", func(t *testing.T) {
		// rv995: a checkpoint deletion in progress on the owner refuses the
		// fence (§2.2 step 3: no deletion in progress).
		f := newDamageFenceFixture(t, false)
		flip(t, f, checkpoint.MemoryFileName)
		cmd := f.fenceCommand(t)
		if e := os.Mkdir(filepath.Join(f.fleet.managerProfile(t, f.owner).Workspace, "checkpoint-deletions"), 0700); e != nil {
			t.Fatal(e)
		}
		if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); e == nil {
			t.Fatal("fenced beside a deletion in progress")
		}
		noReceipt(t, f)
	})
	t.Run("abort record", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		g := checkpointProjection{suspended: map[string]SuspendResult{}, resumes: map[string]ResumeCommand{}, aborts: map[string]CheckpointAbortCommand{f.resume.Identity.OperationID: {}}, aborted: map[string]CheckpointAbortResult{}, coldClaims: map[string]CheckpointColdRecoveryCommand{}, owners: map[string]checkpoint.Ownership{}}
		raw, e := os.ReadFile(filepath.Join(f.journal(), f.resume.Manifest.Source.SuspendOperationID+".suspended.json"))
		var s SuspendResult
		if e != nil || decode(raw, &s) != nil {
			t.Fatal("suspend receipt", e)
		}
		g.suspended[f.resume.Manifest.Source.SuspendOperationID] = s
		g.damaged = f.resume.Manifest.Source.SuspendOperationID
		if _, e = checkpointDamageFenceAdmissible(f.fleet.p, f.resume, g); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("admissible beside an abort", e)
		}
		delete(g.aborts, f.resume.Identity.OperationID)
		g.coldClaims[f.resume.Identity.OperationID] = CheckpointColdRecoveryCommand{}
		if _, e = checkpointDamageFenceAdmissible(f.fleet.p, f.resume, g); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("admissible beside a cold claim", e)
		}
	})
	t.Run("misnamed fence receipt", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		flip(t, f, checkpoint.MemoryFileName)
		cmd := f.fenceCommand(t)
		if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); e != nil {
			t.Fatal(e)
		}
		// A fence receipt under another resume's name is a corrupted
		// journal: the projection refuses it.
		other := CheckpointDamageFenceResult{}
		raw, e := os.ReadFile(filepath.Join(f.journal(), f.resume.Identity.OperationID+checkpointDamageFenceSuffix))
		if e != nil || decode(raw, &other) != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(f.journal(), strings.Repeat("7", 32)+checkpointDamageFenceSuffix), raw, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = readCheckpointAccountingProjection(ctx, f.fleet.managerProfile(t, f.owner)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("a misnamed fence receipt was projected", e)
		}
	})
}

// managerProfile is the owner's manager profile, as the fleet builds it.
func (f *PersistentFleet) managerProfile(t *testing.T, owner string) Profile {
	t.Helper()
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	source, ok := entries[owner]
	if !ok {
		t.Fatal("owner route")
	}
	p := f.p
	p.RuntimeProfile = cloneRuntimeProfile(source.RuntimeProfile)
	p.RuntimeProfileSHA256 = source.RuntimeProfileSHA256
	p.Workspace = filepath.Join(f.dir, source.Owner)
	p.UID, p.GID = source.RuntimeUID, source.RuntimeGID
	p.PersistentNetworkMode = source.NetworkMode
	p.networkWorkspace = f.p.Workspace
	return p
}

// After a fence the owner's strict projection, the refusal probe's
// admission, the fleet route accounting and the reboot inventory all see it:
// the strict reader refuses, the fenced resume route is settled, and the
// reboot inventory refuses the unknown record (fail closed, as a REV_S3 or
// S1 projection does for any name it does not know).
func TestCheckpointDamageFenceClosesTheOwner(t *testing.T) {
	ctx := context.Background()
	f := newDamageFenceFixture(t, false)
	changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.MemoryFileName))
	cmd := f.fenceCommand(t)
	p := f.fleet.managerProfile(t, f.owner)
	if g, e := readCheckpointAccountingProjection(ctx, p); e != nil || len(g.damageFenced) != 0 {
		t.Fatal("before the fence", e)
	}
	if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); e != nil {
		t.Fatal(e)
	}
	if _, e := readCheckpointProjection(ctx, p); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("the strict projection admitted a fenced owner", e)
	}
	g, e := readCheckpointAccountingProjection(ctx, p)
	if e != nil || len(g.damageFenced) != 1 || !g.checkpointDamageFenced(f.resume.Manifest.Source.SuspendOperationID) {
		t.Fatal("accounting projection", e)
	}
	entries, e := f.fleet.entries()
	if e != nil {
		t.Fatal(e)
	}
	alias, ok := entries[f.resume.Identity.OperationID]
	if !ok || checkpointRoutePending(alias, g) {
		t.Fatal("the fenced resume route is still pending")
	}
	if _, e = checkpointPreclaimProof(ctx, p, f.resume, g, nil); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("preclaim proof of a fenced capture", e)
	}
	requireAbortInventoryRefusal(t, f.q, "")
}

// rv991: any transition record of the owner refuses the damage admission,
// whatever capture it names, and the probe must name a published capture
// at its pin.
func TestCheckpointDamageProjectionAdmitsNoTransitionRecord(t *testing.T) {
	_, manifest, _ := checkpointCommandFixture()
	id := manifest.Source.SuspendOperationID
	tol := &checkpointDamageTolerance{suspendID: id, checkpointID: manifest.CheckpointID, pin: manifest.SHA256()}
	base := func() checkpointProjection {
		return checkpointProjection{suspended: map[string]SuspendResult{id: {Manifest: manifest}}, transitionOwners: map[string]checkpoint.TransitionOwnership{}, transitionAuthorizations: map[string]TransitionExecutionAuthorization{}, transitionPredecessorDisposed: map[string]TransitionPredecessorDisposalResult{}}
	}
	if e := checkpointDamageProjectionAdmits(base(), tol); e != nil {
		t.Fatal("a clean projection refused", e)
	}
	if e := checkpointDamageProjectionAdmits(base(), nil); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("no tolerance admitted", e)
	}
	other := strings.Repeat("7", 32)
	for name, add := range map[string]func(*checkpointProjection){
		"transition owner":         func(g *checkpointProjection) { g.transitionOwners[other] = checkpoint.TransitionOwnership{} },
		"transition authorization": func(g *checkpointProjection) { g.transitionAuthorizations[other] = TransitionExecutionAuthorization{} },
		"transition predecessor disposed": func(g *checkpointProjection) {
			g.transitionPredecessorDisposed[other] = TransitionPredecessorDisposalResult{}
		},
		"unpublished capture": func(g *checkpointProjection) { delete(g.suspended, id) },
		"another checkpoint": func(g *checkpointProjection) {
			s := g.suspended[id]
			s.Manifest.CheckpointID = other
			g.suspended[id] = s
		},
		"another pin": func(g *checkpointProjection) {
			s := g.suspended[id]
			s.Manifest.Artifacts.Memory.SHA256 = strings.Repeat("0", 64)
			g.suspended[id] = s
		},
	} {
		g := base()
		add(&g)
		if e := checkpointDamageProjectionAdmits(g, tol); !errors.Is(e, ErrRecoveryRequired) {
			t.Error(name, "admitted", e)
		}
	}
}
