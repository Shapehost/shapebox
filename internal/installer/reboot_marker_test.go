package installer

import (
	"os"
	"testing"
)

func TestRebootMarkerObservation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		err          error
		status, code string
	}{
		{"absent", &os.PathError{Op: "lstat", Path: "marker", Err: os.ErrNotExist}, "PreflightPassed", ""},
		{"present", nil, "NeedsReboot", "kernel.reboot_required"},
		{"inaccessible", &os.PathError{Op: "lstat", Path: "marker", Err: os.ErrPermission}, "Blocked", "kernel.reboot_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixtureSnapshot()
			s.Status = "PreflightPassed"
			a := fixtureConfig().Artifacts[0]
			s.Artifacts = []ArtifactObservation{{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: 10}}
			s.recordRebootMarker(tc.err)
			if s.Status != tc.status || s.RebootRequired != (tc.err == nil) || s.PreflightPassed() != (tc.code == "") {
				t.Fatalf("unexpected observation: %+v", s)
			}
			if tc.code != "" && (len(s.Findings) != 1 || s.Findings[0].Code != tc.code || s.Findings[0].Status != tc.status) {
				t.Fatalf("unexpected findings: %+v", s.Findings)
			}
			// The read-only plan can still explain why a host was held.
			if _, err := BuildPlan(fixtureConfig(), s); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRebootMarkerPreservesPriorBlocker(t *testing.T) {
	s := fixtureSnapshot()
	s.add("storage.mount", "Blocked", "Mount identity unavailable")
	s.recordRebootMarker(nil)
	if s.Status != "Blocked" || !s.RebootRequired || s.PreflightPassed() {
		t.Fatalf("pending reboot displaced earlier blocker: %+v", s)
	}
	if len(s.Findings) != 2 || s.Findings[0].Code != "storage.mount" || s.Findings[1].Status != "NeedsReboot" {
		t.Fatalf("missing findings: %+v", s.Findings)
	}
}
