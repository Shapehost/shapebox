package serviceinstall

import (
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
)

func TestPreflightStatusAtPlanAndReplay(t *testing.T) {
	p := fixturePlan()
	p.Snapshot.BootID, p.Snapshot.FilesystemUUID, p.Snapshot.DataDevice = hiBootA, hiUUIDA, 64784
	p.Digest = planHash(p)
	for _, tc := range []struct {
		name, status, finding string
		reboot, want          bool
	}{
		{"clean", "PreflightPassed", "", false, true},
		{"informational", "PreflightPassed", "Observed", false, true},
		{"pending reboot", "NeedsReboot", "NeedsReboot", true, false},
		{"pending flag", "PreflightPassed", "", true, false},
		{"pending finding", "PreflightPassed", "NeedsReboot", false, false},
		{"blocking finding", "PreflightPassed", "Blocked", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := p.Snapshot
			s.Status, s.RebootRequired = tc.status, tc.reboot
			if tc.finding != "" {
				s.Findings = []installer.Finding{{Code: "test", Status: tc.finding}}
			}
			sealed := p
			sealed.Snapshot = s
			sealed.Digest = planHash(sealed)
			if err := ValidatePlan(sealed); (err == nil) != tc.want {
				t.Errorf("ValidatePlan = %v, want accepted %v", err, tc.want)
			}
			if got := sameHost(p, s); got != tc.want {
				t.Errorf("sameHost = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestInconsistentRebootFindingsBlockPlanAndReplay(t *testing.T) {
	p := fixturePlan()
	for _, finding := range []installer.Finding{
		{Code: "kernel.reboot_required", Status: "Observed"},
		{Code: "kernel.reboot_unverified", Status: "Observed"},
		{Code: "kernel.reboot_required"},
		{Code: "other", Status: "needsreboot"},
	} {
		s := p.Snapshot
		s.Findings = []installer.Finding{finding}
		sealed := p
		sealed.Snapshot = s
		if ValidatePlan(SealPlan(sealed)) == nil || sameHost(p, s) {
			t.Errorf("accepted inconsistent preflight finding: %+v", finding)
		}
	}
}
