package nodeclient

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestQualificationRenewalLead(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ elapsed, want time.Duration }{
		{time.Millisecond, time.Minute},
		{15 * time.Second, time.Minute},
		{15*time.Second + 1, time.Minute + 1},
		{75 * time.Second, 2 * time.Minute},
		{135 * time.Second, 3 * time.Minute},
		{150 * time.Second, 3 * time.Minute},
		{time.Duration(1<<63 - 1), 3 * time.Minute},
	} {
		r := hostruntime.Receipt{StartedAt: start, CompletedAt: start.Add(tc.elapsed)}
		p := qualificationProgress{Receipt: &r, Challenge: &qualificationChallenge{IssuedAt: start}, Accepted: &qualificationAccepted{AcceptedAt: start}}
		if got := qualificationRenewalLead(&p); got != tc.want {
			t.Errorf("elapsed %v: got %v, want %v", tc.elapsed, got, tc.want)
		}
	}
}

func TestQualificationRenewalLeadIncludesHelperPreparation(t *testing.T) {
	issued := time.Date(2026, 12, 15, 6, 48, 31, 798067000, time.UTC)
	// The node clock may differ from the control plane. Only compare
	// endpoints on the same host, even if the intervals do not overlap.
	started := issued.Add(3 * time.Hour)
	for _, tc := range []struct {
		name        string
		total, want time.Duration
	}{
		{"installed", 64657733 * time.Microsecond, 109657733 * time.Microsecond},
		{"clock regressed", -time.Second, 99476333 * time.Microsecond},
		{"late replay", 5 * time.Minute, 3 * time.Minute},
		{"saturated", time.Duration(1<<63 - 1), 3 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := qualificationProgress{
				Challenge: &qualificationChallenge{IssuedAt: issued},
				Receipt:   &hostruntime.Receipt{StartedAt: started, CompletedAt: started.Add(54476333 * time.Microsecond)},
				Accepted:  &qualificationAccepted{AcceptedAt: issued.Add(tc.total)},
			}
			if got := qualificationRenewalLead(&p); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
