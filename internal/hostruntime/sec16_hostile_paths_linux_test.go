//go:build linux

package hostruntime

// SEC-16 adversarial path suite for the root helper's category (c) entry
// points (see internal/hostpath/inventory_test.go). Every entry point is
// called through its public function with each hostile component of
// hostpathtest.Components(): it must refuse with ErrInvalid, and nothing
// below the temporary base (the owned workspace and the sentinel tree beside
// it) may be created, changed, deleted, opened or read. A control call with a
// well-formed identifier must not be refused the same way, so the refusal is
// the component's. A second pass plants symlinks to the sentinels at every
// workspace name a well-formed identifier selects and requires that no
// sentinel is opened.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

type sec16Entry struct {
	name string
	// covers names the inventory entries this case exercises.
	covers []string
	call   func(context.Context, *PersistentFleet, string) error
}

const sec16Hash = "1111111111111111111111111111111111111111111111111111111111111111"

func sec16Fleet(root string) *PersistentFleet {
	return &PersistentFleet{ctx: context.Background(), p: Profile{Workspace: root}, dir: filepath.Join(root, "fleet"), limits: FleetLimits{UIDBase: 61001, GIDBase: 61001}, managers: map[string]*PersistentManager{}, qualification: &qualificationLane{}}
}

func sec16Manager(f *PersistentFleet) *PersistentManager {
	return &PersistentManager{ctx: f.ctx, p: f.p}
}

func sec16Entries() []sec16Entry {
	id := hostpathtest.ValidID
	err := func(_ any, e error) error { return e }
	return []sec16Entry{
		{"PersistentFleet.Start", []string{"entry:(*hostruntime.PersistentFleet).Start#id"}, func(c context.Context, f *PersistentFleet, v string) error { return err(f.Start(c, v, sec16Hash)) }},
		{"PersistentFleet.StartNetwork", []string{"entry:(*hostruntime.PersistentFleet).Start#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.StartNetwork(c, v, sec16Hash, "isolated_no_nic"))
		}},
		{"PersistentFleet.StartProfile", []string{"entry:(*hostruntime.PersistentFleet).Start#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.StartProfile(c, v, sec16Hash, "isolated_no_nic", (*runtimeprofile.Shape)(nil)))
		}},
		{"PersistentFleet.Inspect", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(f.Inspect(c, v)) }},
		{"PersistentFleet.Stop", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(f.Stop(c, v)) }},
		{"PersistentFleet.Delete id", []string{"entry:(*hostruntime.PersistentFleet).Delete#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.Delete(c, v, sec16Hash, id[:31]+"1"))
		}},
		{"PersistentManager.Delete id", nil, func(c context.Context, f *PersistentFleet, v string) error {
			return err(sec16Manager(f).Delete(c, v, sec16Hash, id[:31]+"1"))
		}},
		{"PersistentManager.Delete deleteID", nil, func(c context.Context, f *PersistentFleet, v string) error {
			return err(sec16Manager(f).Delete(c, id[:31]+"1", sec16Hash, v))
		}},
		{"PersistentFleet.StopAuthorized id", []string{"entry:(*hostruntime.PersistentFleet).StopAuthorized#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.StopAuthorized(c, v, sec16Hash, id[:31]+"1"))
		}},
		{"PersistentManager.StopAuthorized id", nil, func(c context.Context, f *PersistentFleet, v string) error {
			return err(sec16Manager(f).StopAuthorized(c, v, sec16Hash, id[:31]+"1"))
		}},
		{"PersistentManager.StopAuthorized stopID", nil, func(c context.Context, f *PersistentFleet, v string) error {
			return err(sec16Manager(f).StopAuthorized(c, id[:31]+"1", sec16Hash, v))
		}},
		{"PersistentFleet.LookupRetainedStopped", []string{"entry:(*hostruntime.PersistentFleet).LookupRetainedStopped#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.LookupRetainedStopped(c, v, sec16Hash))
		}},
		{"PersistentFleet.DeleteRetainedStopped id", []string{"entry:(*hostruntime.PersistentFleet).DeleteRetainedStopped#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.DeleteRetainedStopped(c, v, sec16Hash, id[:31]+"1"))
		}},
		{"PersistentFleet.GetSnapshot", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(f.GetSnapshot(c, v)) }},
		{"PersistentFleet.LookupSuspended", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(f.LookupSuspended(c, v)) }},
		{"PersistentFleet.LookupQualification", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(f.LookupQualification(c, v)) }},
		{"PersistentFleet.FenceQualification", []string{"entry:(*hostruntime.PersistentFleet).FenceQualification#id"}, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.FenceQualification(c, v))
		}},
		{"PersistentFleet.RunQualification", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(f.RunQualification(c, v, nil)) }},
		{"PersistentFleet.LookupQualificationProvenance", nil, func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.LookupQualificationProvenance(c, v))
		}},
		{"Run", []string{"entry:hostruntime.Run#id"}, func(c context.Context, f *PersistentFleet, v string) error { return err(Run(c, f.p, v)) }},
		{"RunWithPolicy", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(RunWithPolicy(c, f.p, v, nil)) }},
		{"Fence", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(Fence(c, f.p, v)) }},
		{"Lookup", nil, func(c context.Context, f *PersistentFleet, v string) error { return err(Lookup(c, f.p, v)) }},
	}
}

func TestSEC16HostileComponentsRefusedByHelperEntryPoints(t *testing.T) {
	ctx := context.Background()
	for _, e := range sec16Entries() {
		t.Run(e.name, func(t *testing.T) {
			l := hostpathtest.NewLayout(t)
			defer l.Close()
			f := sec16Fleet(l.Root)
			l.Arm(t)
			for _, c := range hostpathtest.Components() {
				err := e.call(ctx, f, c.Value)
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("%s(%s %q) = %v, want ErrInvalid", e.name, c.Name, c.Value, err)
				}
				l.Check(t, e.name+" "+c.Name)
			}
		})
	}
}

// TestSEC16HelperEntryControlsReachPastValidation shows the refusals above
// are the component's: the same call with a well-formed identifier is not
// refused with ErrInvalid by the identifier check. Entries whose control
// still answers ErrInvalid are refused by another check of the minimal
// fleet first; they are listed so the overlap is explicit.
func TestSEC16HelperEntryControlsReachPastValidation(t *testing.T) {
	overlapping := map[string]string{
		"RunWithPolicy":                       "a nil policy observer is refused after the identifier check",
		"Fence":                               "validateProfile refuses the minimal profile after the identifier check",
		"Lookup":                              "validateProfile refuses the minimal profile after the identifier check",
		"PersistentFleet.FenceQualification":  "the minimal fleet's qualification lane is not enabled",
		"PersistentFleet.RunQualification":    "the minimal fleet's qualification lane is not enabled",
		"PersistentFleet.LookupQualification": "the minimal fleet's qualification lane is not enabled",
	}
	ctx := context.Background()
	seen := map[string]bool{}
	for _, e := range sec16Entries() {
		t.Run(e.name, func(t *testing.T) {
			l := hostpathtest.NewLayout(t)
			defer l.Close()
			err := e.call(ctx, sec16Fleet(l.Root), hostpathtest.ValidID)
			why, listed := overlapping[e.name]
			if listed {
				seen[e.name] = true
			}
			if errors.Is(err, ErrInvalid) && (!listed || why == "") {
				t.Errorf("control %s(valid id) = %v: the hostile refusals do not prove the identifier check", e.name, err)
			}
			if !errors.Is(err, ErrInvalid) && listed && why != "" {
				t.Errorf("control %s(valid id) = %v: listed as overlapping (%s) but reaches past validation; remove it from the list", e.name, err, why)
			}
			t.Logf("control %s = %v", e.name, err)
		})
	}
	for name := range overlapping {
		if !seen[name] {
			t.Errorf("overlap entry %q names no entry point", name)
		}
	}
}

// sec16PlantedNames are the workspace names a well-formed identifier selects
// in the helper's state families.
var sec16PlantedDirs = []string{"fleet", "operations", "paired-snapshots", "snapshot-exports", "checkpoint-captures", "persistent-disks", "persistent-network", "qualification", "fleet-qualification"}

// TestSEC16HelperEntryPointsDoNotFollowPlantedLinks plants, in every state
// family directory, `<id>` -> the sentinel directory and `<id>.json` (and
// the other journal suffixes) -> a sentinel file, then calls every entry
// point with that id. Whatever it answers, no sentinel may be opened or
// changed.
func TestSEC16HelperEntryPointsDoNotFollowPlantedLinks(t *testing.T) {
	ctx := context.Background()
	id := hostpathtest.ValidID
	for _, e := range sec16Entries() {
		t.Run(e.name, func(t *testing.T) {
			l := hostpathtest.NewLayout(t)
			defer l.Close()
			for _, d := range sec16PlantedDirs {
				dir := filepath.Join(l.Root, d)
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				rel, _ := filepath.Rel(dir, l.Outside)
				if err := os.Symlink(filepath.Join(rel, id), filepath.Join(dir, id)); err != nil {
					t.Fatal(err)
				}
				for _, suffix := range []string{".json", ".intent.json", ".result.json", ".completed.json", ".seal.json", ".active.json"} {
					if err := os.Symlink(filepath.Join(rel, id+".json"), filepath.Join(dir, id+suffix)); err != nil {
						t.Fatal(err)
					}
				}
			}
			l.Arm(t)
			err := e.call(ctx, sec16Fleet(l.Root), id)
			if err == nil {
				t.Errorf("%s(valid id) over planted links succeeded", e.name)
			}
			l.Check(t, e.name+" planted links")
		})
	}
}

// sec16CommandFields are the inventory's category (c) record fields of the
// helper's commands (internal/hostpath inventory, c:field leaves).
var sec16CommandFields = map[string]bool{
	"checkpoint.Manifest.CheckpointID": true, "checkpoint.ResumeIdentity.OperationID": true,
	"checkpoint.Source.DiskOwnerOperationID": true, "checkpoint.Source.StartOperationID": true, "checkpoint.Source.SuspendOperationID": true,
	"hostruntime.CheckpointCleanupCommand.DiskOwnerOperationID": true, "hostruntime.CheckpointCleanupCommand.StartOperationID": true,
	"hostruntime.CheckpointColdOrigin.ColdCommandSHA256": true, "hostruntime.CheckpointColdOrigin.ColdOperationID": true,
	"hostruntime.CheckpointColdOrigin.SourceDiskOwnerOperationID": true, "hostruntime.CheckpointPin.CheckpointID": true,
	"hostruntime.ExportCommand.PublicationID": true, "hostruntime.ExportCommand.SnapshotID": true,
	"hostruntime.OrdinaryResumeCleanupCommand.DiskOwnerOperationID": true, "hostruntime.SnapshotCommand.OperationID": true,
	"hostruntime.SnapshotCommand.SnapshotID": true, "hostruntime.SnapshotCommand.SourceStartOperationID": true,
	"hostruntime.TransitionCleanupCommand.DiskOwnerOperationID": true, "hostruntime.RestartSpec.OperationID": true,
	"hostruntime.RestartSpec.PreviousOperationID": true, "hostruntime.SnapshotRestoreSpec.OperationID": true,
	"hostruntime.SuspendCommand.CheckpointID": true, "hostruntime.PersistentOwnership.OperationID": true,
	"hostruntime.PersistentStatus.OperationID": true, "hostruntime.RecoveryOwnerClaim.OwnerOperationID": true,
	"hostruntime.RecoveryOwnerProfile.OwnerOperationID": true, "hostruntime.RecoveryRequest.OperationID": true,
	"hostruntime.RecoveryRuntimeContext.OperationID": true, "hostruntime.RecoveryRuntimeContext.OwnerOperationID": true,
	"hostruntime.ShutdownEvidence.StartOperationID": true,
}

type sec16Command struct {
	name  string
	value any
	valid func(any) bool
	// want lists the category (c) fields the fixture must contain.
	want []string
}

func sec16Commands(t *testing.T) []sec16Command {
	suspend, manifest, resume := checkpointCommandFixture()
	collect, _ := checkpointCollectFixture()
	cold, _ := coldRecoveryFixture()
	cleanup, _, _ := ordinaryCleanupFixture()
	disposal, _, _ := ordinaryDisposalFixture()
	recovery, _, _ := ordinaryRecoveryFixture()
	resumeDisposal, _ := disposalFixture(t)
	transitionCollect, _ := transitionCollectFixture(t)
	transitionResume := transitionExecutionFixture(t)
	predecessor, _ := transitionPredecessorDisposalFixture(t)
	terminal, _ := transitionTerminalFixture(t, "never_launched")
	return []sec16Command{
		{"SuspendCommand", suspend, func(v any) bool { return v.(SuspendCommand).Valid() }, []string{"hostruntime.SuspendCommand.CheckpointID", "checkpoint.Source.DiskOwnerOperationID", "checkpoint.Source.StartOperationID", "checkpoint.Source.SuspendOperationID"}},
		{"checkpoint.Manifest", manifest, func(v any) bool { return v.(checkpoint.Manifest).Valid() }, []string{"checkpoint.Manifest.CheckpointID", "checkpoint.Source.DiskOwnerOperationID"}},
		{"ResumeCommand", resume, func(v any) bool { return v.(ResumeCommand).Valid() }, []string{"checkpoint.Manifest.CheckpointID", "checkpoint.ResumeIdentity.OperationID"}},
		{"CheckpointCollectCommand", collect, func(v any) bool { return v.(CheckpointCollectCommand).Valid() }, []string{"checkpoint.Manifest.CheckpointID"}},
		{"CheckpointColdRecoveryCommand", cold, func(v any) bool { return v.(CheckpointColdRecoveryCommand).Valid() }, []string{"checkpoint.Manifest.CheckpointID"}},
		{"OrdinaryResumeCleanupCommand", cleanup, func(v any) bool { return v.(OrdinaryResumeCleanupCommand).Valid() }, []string{"hostruntime.OrdinaryResumeCleanupCommand.DiskOwnerOperationID"}},
		{"OrdinaryResumeDisposalCommand", disposal, func(v any) bool { return v.(OrdinaryResumeDisposalCommand).Valid() }, nil},
		{"OrdinaryResumeRecoveryCommand", recovery, func(v any) bool { return v.(OrdinaryResumeRecoveryCommand).Valid() }, nil},
		{"CheckpointResumeDisposalCommand", resumeDisposal, func(v any) bool { return v.(CheckpointResumeDisposalCommand).Valid() }, nil},
		{"TransitionCollectCommand", transitionCollect, func(v any) bool { return v.(TransitionCollectCommand).Valid() }, nil},
		{"TransitionResumeCommand", transitionResume, func(v any) bool { return v.(TransitionResumeCommand).Valid() }, nil},
		{"TransitionPredecessorDisposalCommand", predecessor, func(v any) bool { return v.(TransitionPredecessorDisposalCommand).Valid() }, nil},
		{"TransitionTerminalCommand", terminal, func(v any) bool { return v.(TransitionTerminalCommand).Valid() }, nil},
		{"SnapshotCommand", snapshotTestCommand(), func(v any) bool { return v.(SnapshotCommand).Valid() }, []string{"hostruntime.SnapshotCommand.OperationID", "hostruntime.SnapshotCommand.SnapshotID", "hostruntime.SnapshotCommand.SourceStartOperationID"}},
		{"ExportCommand", exportTestCommand(), func(v any) bool { return v.(ExportCommand).Valid() }, []string{"hostruntime.ExportCommand.PublicationID", "hostruntime.ExportCommand.SnapshotID"}},
	}
}

// TestSEC16HostileComponentsRefusedByCommandValidators injects every hostile
// component into every category (c) field of each helper command fixture
// and requires the command's public Valid gate, which each helper entry
// point calls before it builds a path, to refuse the copy.
func TestSEC16HostileComponentsRefusedByCommandValidators(t *testing.T) {
	for _, c := range sec16Commands(t) {
		t.Run(c.name, func(t *testing.T) {
			if !c.valid(c.value) {
				t.Fatalf("fixture %s is not valid", c.name)
			}
			mutations, found := hostpathtest.Mutate(c.value, sec16CommandFields)
			for _, w := range c.want {
				if !found[w] {
					t.Errorf("fixture %s has no field %s", c.name, w)
				}
			}
			if len(found) == 0 {
				t.Fatalf("fixture %s has no category (c) field", c.name)
			}
			refused := map[string]bool{}
			for _, m := range mutations {
				if c.valid(m.Value) {
					t.Errorf("%s.Valid() accepted %s = %s %q", c.name, m.Path, m.Case.Name, m.Case.Value)
				} else {
					refused[m.Path] = true
				}
			}
			t.Logf("%s: %d mutations over %d fields %v", c.name, len(mutations), len(found), keys(found))
		})
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestSEC16HostileFleetRecordRefused plants a fleet record (a file the helper
// reads back from its own state directory) whose owner is each hostile
// component, and calls the public lookups that read it with the record's
// well-formed id: every call must refuse with ErrRecoveryRequired before the
// owner reaches a path, and nothing outside the record may be touched.
func TestSEC16HostileFleetRecordRefused(t *testing.T) {
	ctx := context.Background()
	_, manifest, _ := checkpointCommandFixture()
	shape := manifest.Resources
	id := hostpathtest.ValidID
	write := func(t *testing.T, f *PersistentFleet, owner string) {
		t.Helper()
		if err := os.Mkdir(f.dir, 0o700); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(f.dir, id+".json"))
		v := fleetEntry{Version: 1, OperationID: id, Owner: owner, CommandSHA256: sec16Hash, ProfileSHA256: profileHash(f.p), RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: 61001, RuntimeGID: 61001, NetworkMode: "isolated_no_nic"}
		if err := writeExclusive(f.dir, id+".json", v); err != nil {
			t.Fatal(err)
		}
	}
	calls := map[string]func(*PersistentFleet) error{
		"Inspect":               func(f *PersistentFleet) error { _, e := f.Inspect(ctx, id); return e },
		"Stop":                  func(f *PersistentFleet) error { _, e := f.Stop(ctx, id); return e },
		"LookupRetainedStopped": func(f *PersistentFleet) error { _, e := f.LookupRetainedStopped(ctx, id, sec16Hash); return e },
		"Delete":                func(f *PersistentFleet) error { _, e := f.Delete(ctx, id, sec16Hash, id[:31]+"1"); return e },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			l := hostpathtest.NewLayout(t)
			defer l.Close()
			f := sec16Fleet(l.Root)
			write(t, f, id)
			if _, err := f.entries(); err != nil {
				t.Fatalf("control record refused: %v", err)
			}
			for _, c := range hostpathtest.Components() {
				write(t, f, c.Value)
				l.Arm(t)
				if err := call(f); !errors.Is(err, ErrRecoveryRequired) {
					t.Errorf("%s with owner %s %q = %v, want ErrRecoveryRequired", name, c.Name, c.Value, err)
				}
				l.Check(t, name+" owner "+c.Name)
			}
		})
	}
}
