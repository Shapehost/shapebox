//go:build linux

package hostruntime

// SEC-16: Fence and Lookup over an inspection-valid profile. With the
// minimal fixture of sec16_hostile_paths_linux_test.go these two entry points
// refuse every call in validateInspectionProfile, so their hostile refusals
// did not isolate the identifier check (SEC-65). Here the profile passes
// inspection validation (root-owned workspace below /run, as
// TestInspectionLoaderDoesNotRequireArtifactFiles), a well-formed control id
// reaches the workspace, and every hostile component must still be refused
// with ErrInvalid, with nothing below the temporary base created, changed,
// deleted, opened or read.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

func sec16InspectionLayout(t *testing.T) (*hostpathtest.Layout, Profile) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned protected namespace required")
	}
	base, err := os.MkdirTemp("/run", "agents-cloud-sec16-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	l := hostpathtest.NewLayoutAt(t, base)
	p := Profile{Version: 1, Workspace: l.Root, UID: 61001, GID: 61001}
	for i, a := range []*Artifact{&p.Firecracker, &p.Jailer, &p.Kernel, &p.RootFS, &p.DataDisk} {
		a.Path = filepath.Join(base, "artifacts", []string{"fc", "jailer", "kernel", "root", "data"}[i])
		a.SHA256 = profileHash(Profile{})
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "profile.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadProfileForInspection(file)
	if err != nil {
		t.Fatal(err)
	}
	return l, loaded
}

func TestSEC16InspectionEntryPointsRefuseHostileComponents(t *testing.T) {
	ctx := context.Background()
	for _, e := range []struct {
		name string
		call func(Profile, string) error
		// control is what a well-formed, unknown id answers: past the
		// identifier check and the profile check.
		control func(error) bool
	}{
		{"Lookup", func(p Profile, id string) error { _, e := Lookup(ctx, p, id); return e }, func(e error) bool { return errors.Is(e, ErrNotFound) }},
		{"Fence", func(p Profile, id string) error { _, e := Fence(ctx, p, id); return e }, func(e error) bool { return e == nil }},
	} {
		t.Run(e.name, func(t *testing.T) {
			l, p := sec16InspectionLayout(t)
			defer l.Close()
			l.Arm(t)
			for _, c := range hostpathtest.Components() {
				if err := e.call(p, c.Value); !errors.Is(err, ErrInvalid) {
					t.Errorf("%s(%s %q) = %v, want ErrInvalid", e.name, c.Name, c.Value, err)
				}
				l.Check(t, e.name+" "+c.Name)
			}
			if err := e.call(p, hostpathtest.ValidID); !e.control(err) {
				t.Errorf("%s(valid id) = %v: the control did not reach past validation", e.name, err)
			}
			l.CheckOutside(t, e.name+" control")
		})
	}
}
