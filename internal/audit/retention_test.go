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
	if report.Events != 5 || report.Expired != 2 || report.Future != 1 || report.ExpiredPrefix != 0 || report.BlockedExpired != 2 {
		t.Fatal(report)
	}
}

func TestRetentionPrefixStopsAtFirstNewerEvent(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-eventRetention)
	for _, newer := range []time.Time{cutoff.Add(time.Microsecond), now.Add(time.Microsecond)} {
		r := RetentionReport{CheckedAt: now, Cutoff: cutoff}
		r.observe(cutoff)
		r.observe(cutoff.Add(-time.Hour))
		if r.ExpiredPrefix != 2 || r.BlockedExpired != 0 {
			t.Fatal(r)
		}
		r.observe(newer)
		r.observe(cutoff)
		r.observe(now)
		r.observe(cutoff.Add(-time.Hour))
		if r.Events != 6 || r.Expired != 4 || r.ExpiredPrefix != 2 || r.BlockedExpired != 2 {
			t.Fatal(r)
		}
	}
}
