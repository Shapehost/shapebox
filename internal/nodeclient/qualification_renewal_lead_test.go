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
		if got := qualificationRenewalLead(&r); got != tc.want {
			t.Errorf("elapsed %v: got %v, want %v", tc.elapsed, got, tc.want)
		}
	}
}
