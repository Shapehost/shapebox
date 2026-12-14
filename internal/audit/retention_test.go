package audit

import (
	"testing"
	"time"
)

func TestEventRetentionBoundary(t *testing.T) {
	now := time.Date(2025, 3, 1, 1, 2, 3, 4000, time.UTC)
	cutoff := time.Date(2024, 1, 26, 1, 2, 3, 4000, time.UTC)
	if !now.Add(-eventRetention).Equal(cutoff) {
		t.Fatal("expected 400 elapsed days across leap year")
	}
	report := RetentionReport{CheckedAt: now, Cutoff: cutoff}
	for _, at := range []time.Time{cutoff.Add(time.Microsecond), now, cutoff.In(time.FixedZone("local", 8*3600)), now.Add(time.Microsecond), cutoff.Add(-time.Microsecond)} {
		report.observe(at)
	}
	if report.Events != 5 || report.Expired != 2 || report.Future != 1 {
		t.Fatal(report)
	}
}
