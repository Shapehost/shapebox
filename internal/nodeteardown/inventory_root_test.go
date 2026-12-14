package nodeteardown

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestPairedWorkspaceScope(t *testing.T) {
	const ws = "/data/runtime/fleet-root"
	for _, tc := range []struct {
		name, workspace, mount string
		want                   bool
	}{
		{"direct", "/data/work", "/", true},
		{"nested", ws, "/data", true},
		{"sibling", ws, ws + "-other", true},
		{"max depth", "/data" + strings.Repeat("/w", 32), "/", true},
		{"too deep", "/data" + strings.Repeat("/w", 33), "/", false},
		{"same", "/data", "/", false},
		{"other tree", "/data-copy/work", "/", false},
		{"escape", "/data/x/../work", "/", false},
		{"trailing slash", ws + "/", "/", false},
		{"control", ws + "\n", "/", false},
		{"ancestor mount", ws, "/data/runtime", false},
		{"root mount", ws, ws, false},
		{"nested mount", ws, ws + "/fleet", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			only := Unattributed{Object: tc.workspace + "/paired-snapshots", Reason: ReasonInventoryRequired}
			names, ok := pairedWorkspacePath("/data", tc.workspace, []Unattributed{only}, []string{tc.mount})
			if ok != tc.want || ok && "/data/"+strings.Join(names, "/") != tc.workspace || !ok && names != nil {
				t.Fatal(names, ok)
			}
		})
	}
	valid := Unattributed{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}
	restores := Unattributed{Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}
	for _, blockers := range [][]Unattributed{{valid, restores}, {restores, valid}} {
		if _, ok := pairedWorkspacePath("/data", ws, blockers, []string{"/"}); !ok {
			t.Fatal("paired fork context refused")
		}
	}
	for _, blockers := range [][]Unattributed{nil, {restores}, {valid, restores, valid}, {valid, valid}, {{Object: ws + "/other", Reason: ReasonInventoryRequired}}, {{Object: valid.Object, Reason: ReasonUnsafeAncestor}}} {
		if _, ok := pairedWorkspacePath("/data", ws, blockers, []string{"/"}); ok {
			t.Fatal("unrelated blocker admitted")
		}
	}
	if _, ok := pairedWorkspacePath("/data", ws, []Unattributed{valid}, nil); ok {
		t.Fatal("missing mount list")
	}
}

func TestPairedInventoryStoppedUnit(t *testing.T) {
	name := serviceinstall.HelperUnitName
	s := serviceinstall.ServiceState{LoadState: "loaded", ActiveState: "inactive", FragmentPath: serviceinstall.TeardownUnitDir + "/" + name}
	if !pairedUnitStopped(s, name) {
		t.Fatal("inactive unit refused")
	}
	s.ActiveState = "failed"
	if !pairedUnitStopped(s, name) {
		t.Fatal("failed stopped unit refused")
	}
	for _, change := range []func(*serviceinstall.ServiceState){
		func(v *serviceinstall.ServiceState) { v.ActiveState = "activating" },
		func(v *serviceinstall.ServiceState) { v.MainPID = 1 },
		func(v *serviceinstall.ServiceState) { v.LoadState = "not-found" },
		func(v *serviceinstall.ServiceState) { v.FragmentPath = "/other" },
		func(v *serviceinstall.ServiceState) { v.DropInPaths = "/other" },
	} {
		bad := s
		change(&bad)
		if pairedUnitStopped(bad, name) {
			t.Fatal("unverified stop accepted", bad)
		}
	}
}
