//go:build linux

package hostruntime

// SEC-65: the qualification lane's identifier entry points and RunWithPolicy
// over a full fixture. With the minimal fleet of
// sec16_hostile_paths_linux_test.go these refuse a well-formed control with
// ErrInvalid before the identifier check (no lane, nil observer, profile not
// valid), so their hostile refusals did not isolate that check. Here the
// fleet's profile passes inspection validation (sec16InspectionLayout), the
// lane is set up by the product's laneWorkspace, every call has a policy
// observer, and a well-formed id must reach past validation; every hostile
// component must still be refused with ErrInvalid with nothing below the
// temporary base created, changed, deleted, opened or read. A second pass
// plants links to the sentinels at every journal name a well-formed id
// selects in the fleet and lane workspaces; no sentinel may be opened.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

func sec65Observer(context.Context, string) (string, error) { return sec16Hash, nil }

type sec65LaneEntry struct {
	name string
	call func(context.Context, *PersistentFleet, string) error
}

func sec65LaneEntries() []sec65LaneEntry {
	err := func(_ any, e error) error { return e }
	return []sec65LaneEntry{
		{"PersistentFleet.FenceQualification", func(c context.Context, f *PersistentFleet, v string) error { return err(f.FenceQualification(c, v)) }},
		{"PersistentFleet.RunQualification", func(c context.Context, f *PersistentFleet, v string) error {
			return err(f.RunQualification(c, v, sec65Observer))
		}},
		{"PersistentFleet.LookupQualification", func(c context.Context, f *PersistentFleet, v string) error { return err(f.LookupQualification(c, v)) }},
		{"RunWithPolicy", func(c context.Context, f *PersistentFleet, v string) error {
			return err(RunWithPolicy(c, f.qualification.profile, v, sec65Observer))
		}},
	}
}

// sec65LaneFleet is a fleet over an inspection-valid profile with the
// qualification lane set up the way EnableQualificationLane does.
func sec65LaneFleet(t *testing.T) (*hostpathtest.Layout, *PersistentFleet) {
	t.Helper()
	l, p := sec16InspectionLayout(t)
	if err := os.Chmod(l.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	// The lane runs the restricted network (qualificationLaneProfile sets
	// restricted_ipv4_egress), which validateProfile requires the fleet's
	// profile to enable.
	p.RestrictedNetwork = true
	lane, err := laneWorkspace(p)
	if err != nil {
		t.Fatal(err)
	}
	f := &PersistentFleet{ctx: context.Background(), p: p, dir: filepath.Join(p.Workspace, "fleet"), limits: FleetLimits{UIDBase: 61001, GIDBase: 61001}, managers: map[string]*PersistentManager{}, qualification: &qualificationLane{profile: lane}}
	return l, f
}

func TestSEC65QualificationLaneControlsReachPastValidation(t *testing.T) {
	ctx := context.Background()
	for _, e := range sec65LaneEntries() {
		t.Run(e.name, func(t *testing.T) {
			l, f := sec65LaneFleet(t)
			defer l.Close()
			l.Arm(t)
			err := e.call(ctx, f, hostpathtest.ValidID)
			if errors.Is(err, ErrInvalid) {
				t.Errorf("control %s(valid id) = %v: the hostile refusals would not prove the identifier check", e.name, err)
			}
			t.Logf("control %s = %v", e.name, err)
			l.CheckOutside(t, e.name+" control")
		})
	}
}

func TestSEC65QualificationLaneRefusesHostileComponents(t *testing.T) {
	ctx := context.Background()
	for _, e := range sec65LaneEntries() {
		t.Run(e.name, func(t *testing.T) {
			l, f := sec65LaneFleet(t)
			defer l.Close()
			l.Arm(t)
			for _, c := range hostpathtest.Components() {
				if err := e.call(ctx, f, c.Value); !errors.Is(err, ErrInvalid) {
					t.Errorf("%s(%s %q) = %v, want ErrInvalid", e.name, c.Name, c.Value, err)
				}
				l.Check(t, e.name+" "+c.Name)
			}
		})
	}
}

func TestSEC65QualificationLaneDoesNotFollowPlantedLinks(t *testing.T) {
	ctx := context.Background()
	id := hostpathtest.ValidID
	for _, e := range sec65LaneEntries() {
		t.Run(e.name, func(t *testing.T) {
			l, f := sec65LaneFleet(t)
			defer l.Close()
			for _, root := range []string{f.p.Workspace, f.qualification.profile.Workspace} {
				for _, d := range []string{"operations", "runs"} {
					dir := filepath.Join(root, d)
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					rel, _ := filepath.Rel(dir, l.Outside)
					if err := os.Symlink(filepath.Join(rel, id), filepath.Join(dir, id)); err != nil {
						t.Fatal(err)
					}
					for _, suffix := range []string{".json", ".intent.json", ".receipt.json", ".fence.json", ".lock"} {
						if err := os.Symlink(filepath.Join(rel, id+".json"), filepath.Join(dir, id+suffix)); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			l.Arm(t)
			err := e.call(ctx, f, id)
			if err == nil {
				t.Errorf("%s(valid id) over planted links succeeded", e.name)
			}
			t.Logf("%s over planted links = %v", e.name, err)
			l.CheckOutside(t, e.name+" planted links")
		})
	}
}
